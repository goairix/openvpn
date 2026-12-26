package coordinator

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	dataplane "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

const (
	defaultAdminLogBufferLines = 1000
	maxRawLogReadBytes         = 2 << 20 // 2 MiB hard cap for log tail reads.
)

var (
	adminLogBufOnce   sync.Once
	adminLogBufInst   *LogBuffer
	gatewayLogBufOnce sync.Once
	gatewayLogBufInst *LogBuffer

	redactPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(PrivateKey|PresharedKey|Password|BindPassword|ClientSecret|SecretKey|Secret)\s*[:=]\s*\S+`),
		regexp.MustCompile(`(?i)(Authorization:\s*Bearer\s+)\S+`),
		regexp.MustCompile(`\bgax_(?:me|sa)_[A-Za-z0-9_-]{8,}\b`),
		regexp.MustCompile(`(?i)([?&](?:ticket|token|secret|password)=)[^&\s]+`),
		regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
	}
	isoTimestampPrefixRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+(.*)$`)
	goLogTimestampRe     = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+(.*)$`)
)

// LogBuffer is a bounded, thread-safe in-memory line ring buffer used as a fallback
// log sink for openvpn-admin when systemd journald is unavailable (e.g. Docker or macOS dev).
type LogBuffer struct {
	mu      sync.Mutex
	max     int
	lines   []string
	partial string
}

// AdminLogBuffer returns the process-wide in-memory log buffer for openvpn-admin.
func AdminLogBuffer() *LogBuffer {
	adminLogBufOnce.Do(func() {
		adminLogBufInst = NewLogBuffer(defaultAdminLogBufferLines)
	})
	return adminLogBufInst
}

// GatewayLogBuffer returns the process-wide in-memory log buffer for openvpn-gateway.
func GatewayLogBuffer() *LogBuffer {
	gatewayLogBufOnce.Do(func() {
		gatewayLogBufInst = NewLogBuffer(defaultAdminLogBufferLines)
	})
	return gatewayLogBufInst
}

// NewLogBuffer constructs a LogBuffer retaining at most maxLines lines.
func NewLogBuffer(maxLines int) *LogBuffer {
	if maxLines <= 0 {
		maxLines = defaultAdminLogBufferLines
	}
	return &LogBuffer{max: maxLines}
}

// Write appends log output bytes into the bounded line ring buffer.
func (b *LogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	chunk := b.partial + string(p)
	parts := strings.Split(chunk, "\n")
	b.partial = parts[len(parts)-1]
	for _, line := range parts[:len(parts)-1] {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		b.lines = append(b.lines, line)
		if len(b.lines) > b.max {
			b.lines = b.lines[len(b.lines)-b.max:]
		}
	}
	return len(p), nil
}

// Tail returns up to n most recent captured lines.
func (b *LogBuffer) Tail(n int) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n <= 0 || n >= len(b.lines) {
		out := make([]string, len(b.lines))
		copy(out, b.lines)
		return out
	}
	out := make([]string, n)
	copy(out, b.lines[len(b.lines)-n:])
	return out
}

// RegisterServiceLogs exposes GET /service-logs on the privileged gateway socket,
// allowing openvpn-admin to read systemd journald / daemon logs strictly from a fixed allowlist.
func RegisterServiceLogs(mux *http.ServeMux) {
	mux.HandleFunc("GET /service-logs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		rawQ, parseErr := url.ParseQuery(r.URL.RawQuery)
		if parseErr != nil {
			http.Error(w, "invalid query parameters", http.StatusBadRequest)
			return
		}
		lines, _ := strconv.Atoi(strings.TrimSpace(rawQ.Get("lines")))
		query, meta, err := obsmodel.NormalizeServiceLogQuery(obsmodel.ServiceLogQuery{
			Service: rawQ.Get("service"),
			Lines:   lines,
			Since:   rawQ.Get("since"),
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		res := collectHostServiceLogs(r.Context(), query, meta)
		_ = json.NewEncoder(w).Encode(res)
	})
}

// ReadServiceLogs fetches service logs from the gateway over the local Unix socket client.
func ReadServiceLogs(ctx context.Context, client *dataplane.Client, query obsmodel.ServiceLogQuery) (obsmodel.ServiceLogsResult, error) {
	if client == nil {
		return obsmodel.ServiceLogsResult{}, errors.New("gateway client unavailable")
	}
	q := url.Values{}
	q.Set("service", query.Service)
	q.Set("lines", strconv.Itoa(query.Lines))
	if query.Since != "" {
		q.Set("since", query.Since)
	}
	var out obsmodel.ServiceLogsResult
	err := client.Do(ctx, http.MethodGet, "/service-logs?"+q.Encode(), nil, &out)
	return out, err
}

func collectHostServiceLogs(ctx context.Context, query obsmodel.ServiceLogQuery, meta obsmodel.ServiceLogMeta) obsmodel.ServiceLogsResult {
	now := time.Now().UTC()
	base := obsmodel.ServiceLogsResult{
		Service:    meta.ID,
		Unit:       meta.Unit,
		Source:     "unavailable",
		Available:  false,
		ObservedAt: now,
		Entries:    []obsmodel.ServiceLogEntry{},
		Services:   obsmodel.AllowedLogServices(),
	}

	// 1. Primary source on Linux systemd hosts: journalctl with fixed allowlisted unit names.
	if journalPath, err := exec.LookPath("journalctl"); err == nil && journalPath != "" {
		units := candidateJournalUnits(meta)
		var lastErr error
		for _, unit := range units {
			rawLines, runErr := runJournalctl(ctx, journalPath, unit, query.Lines, query.Since)
			if runErr != nil {
				lastErr = runErr
				continue
			}
			if len(rawLines) > 0 {
				entries := ParseAndRedactLogLines(rawLines)
				base.Unit = unit
				base.Source = "journald"
				base.Available = true
				base.TotalLines = len(entries)
				base.Entries = entries
				return base
			}
		}
		if lastErr == nil {
			// journalctl succeeded cleanly with 0 matching entries in the requested time window.
			base.Source = "journald"
			base.Available = true
			return base
		}
		base.Note = fmt.Sprintf("读取 journald 日志失败：%v", lastErr)
	}

	// 2. Fallback for container / file-logged deployments: fixed read-only log file paths.
	for _, path := range candidateLogFiles(meta.ID) {
		rawLines, err := tailLogFile(path, query.Lines)
		if err != nil {
			continue
		}
		entries := ParseAndRedactLogLines(rawLines)
		base.Source = "file"
		base.Available = true
		base.Note = ""
		base.TotalLines = len(entries)
		base.Entries = entries
		return base
	}

	// 3. Fallback for openvpn-gateway when running in Docker / non-systemd hosts: in-process ring buffer.
	if meta.ID == "openvpn-gateway" {
		rawLines := GatewayLogBuffer().Tail(query.Lines)
		entries := ParseAndRedactLogLines(rawLines)
		base.Source = "memory"
		base.Available = true
		base.Note = "当前展示 openvpn-gateway 进程内存缓冲日志（Docker / 非 systemd 环境）"
		base.TotalLines = len(entries)
		base.Entries = entries
		return base
	}

	if base.Note == "" {
		base.Note = "当前运行环境未检测到 systemd journald 或本地日志文件（Docker 容器部署请使用 docker compose logs 查看标准输出）"
	}
	return base
}

func candidateJournalUnits(meta obsmodel.ServiceLogMeta) []string {
	if meta.ID == "strongswan" {
		return []string{"strongswan.service", "strongswan-starter.service"}
	}
	return []string{meta.Unit}
}

func candidateLogFiles(serviceID string) []string {
	switch serviceID {
	case "openvpn-admin":
		return []string{"/var/log/openvpn-management/openvpn-admin.log"}
	case "openvpn-gateway":
		return []string{"/var/log/openvpn-management/openvpn-gateway.log"}
	case "openvpn-managed":
		return []string{
			"/run/supervisor/openvpn.log",
			"/var/log/openvpn-management/openvpn-managed.log",
			"/var/log/supervisor/openvpn.log",
		}
	case "strongswan":
		return []string{
			"/run/supervisor/charon.log",
			"/var/log/openvpn-management/strongswan.log",
			"/var/log/supervisor/charon.log",
		}
	default:
		return nil
	}
}

func journalSinceArg(since string) string {
	switch since {
	case "15m":
		return "-15 min"
	case "1h":
		return "-1 hour"
	case "6h":
		return "-6 hours"
	case "24h":
		return "-24 hours"
	case "7d":
		return "-7 days"
	default:
		return ""
	}
}

func runJournalctl(ctx context.Context, bin, unit string, lines int, since string) ([]string, error) {
	runCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	args := []string{
		"--unit", unit,
		"-n", strconv.Itoa(lines),
		"--no-pager",
		"-o", "short-iso",
	}
	if sinceArg := journalSinceArg(since); sinceArg != "" {
		args = append(args, "--since", sinceArg)
	}
	cmd := exec.CommandContext(runCtx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, errors.New(msg)
		}
		return nil, err
	}
	return splitNonEmptyLines(stdout.Bytes()), nil
}

func tailLogFile(path string, maxLines int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		return nil, errors.New("not a regular log file")
	}
	if info.Size() > maxRawLogReadBytes {
		if _, err := f.Seek(info.Size()-maxRawLogReadBytes, 0); err != nil {
			return nil, err
		}
	}
	var all []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) != "" {
			all = append(all, line)
		}
	}
	if len(all) > maxLines {
		all = all[len(all)-maxLines:]
	}
	return all, sc.Err()
}

func splitNonEmptyLines(data []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed == "-- No entries --" {
			continue
		}
		out = append(out, line)
	}
	return out
}

// ParseAndRedactLogLines parses timestamps, classifies severity levels, and redacts sensitive tokens.
func ParseAndRedactLogLines(lines []string) []obsmodel.ServiceLogEntry {
	out := make([]obsmodel.ServiceLogEntry, 0, len(lines))
	for _, raw := range lines {
		safe := RedactLogLine(raw)
		ts, msg := extractLogTimestamp(safe)
		out = append(out, obsmodel.ServiceLogEntry{
			Timestamp: ts,
			Level:     classifyLogLevel(msg),
			Message:   msg,
			Raw:       safe,
		})
	}
	return out
}

// RedactLogLine masks private key headers, credential assignments, bearer tokens, and platform API tokens.
func RedactLogLine(line string) string {
	out := line
	for i, re := range redactPatterns {
		switch i {
		case 0:
			out = re.ReplaceAllString(out, `$1=[REDACTED]`)
		case 1:
			out = re.ReplaceAllString(out, `${1}[REDACTED]`)
		case 2:
			out = re.ReplaceAllString(out, `gax_[REDACTED]`)
		case 3:
			out = re.ReplaceAllString(out, `${1}[REDACTED]`)
		case 4:
			out = re.ReplaceAllString(out, `[REDACTED PRIVATE KEY BLOCK]`)
		}
	}
	return out
}

func extractLogTimestamp(line string) (string, string) {
	if m := isoTimestampPrefixRe.FindStringSubmatch(line); len(m) == 3 {
		return m[1], m[2]
	}
	if m := goLogTimestampRe.FindStringSubmatch(line); len(m) == 3 {
		return m[1], m[2]
	}
	return "", line
}

func classifyLogLevel(msg string) string {
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "http: tls handshake error from ") {
		return "info"
	}
	for _, tok := range []string{"fatal", "panic", "error", "err=", "failed", "failure", "refused", "denied", "exit-code", "status=1"} {
		if strings.Contains(lower, tok) {
			return "error"
		}
	}
	for _, tok := range []string{"warn", "warning", "timeout", "timed out", "retry", "degraded", "mismatch", "unable to"} {
		if strings.Contains(lower, tok) {
			return "warn"
		}
	}
	return "info"
}
