// Package syslog implements a pure-Go RFC 5424 / RFC 5425 asynchronous SIEM log forwarder.
package syslog

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsport "github.com/goairix/openvpn/internal/domain/observability/port"
)

const (
	// DefaultQueueSize bounds buffered RFC 5424 events so SIEM outages never block control-plane traffic.
	DefaultQueueSize = 2048
	sdElementID      = "goairix@59876"
)

// Dispatcher formats and forwards RFC 5424 messages asynchronously over TLS (RFC 5425), TCP, or UDP.
type Dispatcher struct {
	hostname string
	pid      string

	cfgMu sync.RWMutex
	cfg   obsmodel.SyslogConfig

	queue chan obsmodel.SyslogEvent

	sent    atomic.Uint64
	dropped atomic.Uint64
	errors  atomic.Uint64

	errMu   sync.RWMutex
	lastErr string

	wg sync.WaitGroup
}

var _ obsport.SyslogSink = (*Dispatcher)(nil)

// NewDispatcher constructs a bounded asynchronous RFC 5424 Syslog dispatcher.
func NewDispatcher() *Dispatcher {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = "openvpn-admin"
	}
	return &Dispatcher{
		hostname: sanitizeHeaderToken(host, 255),
		pid:      strconv.Itoa(os.Getpid()),
		queue:    make(chan obsmodel.SyslogEvent, DefaultQueueSize),
	}
}

// Configure atomically updates the live target configuration used by the background worker.
func (d *Dispatcher) Configure(cfg obsmodel.SyslogConfig) {
	d.cfgMu.Lock()
	d.cfg = cfg
	d.cfgMu.Unlock()
}

func (d *Dispatcher) currentConfig() obsmodel.SyslogConfig {
	d.cfgMu.RLock()
	defer d.cfgMu.RUnlock()
	return d.cfg
}

// Enqueue submits an event if its category is enabled; drops non-blockingly when the queue is full.
func (d *Dispatcher) Enqueue(ev obsmodel.SyslogEvent) {
	cfg := d.currentConfig()
	if !cfg.Accepts(ev.Category) {
		return
	}
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	}
	select {
	case d.queue <- ev:
	default:
		d.dropped.Add(1)
	}
}

// Stats returns live queue depth and cumulative delivery counters.
func (d *Dispatcher) Stats() obsmodel.SyslogStats {
	d.errMu.RLock()
	last := d.lastErr
	d.errMu.RUnlock()
	return obsmodel.SyslogStats{
		Queued:    len(d.queue),
		Sent:      d.sent.Load(),
		Dropped:   d.dropped.Load(),
		Errors:    d.errors.Load(),
		LastError: last,
	}
}

func (d *Dispatcher) setLastError(err error) {
	d.errMu.Lock()
	if err == nil {
		d.lastErr = ""
	} else {
		d.lastErr = err.Error()
	}
	d.errMu.Unlock()
}

// Start launches the background sender goroutine until ctx is cancelled.
func (d *Dispatcher) Start(ctx context.Context) {
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		d.run(ctx)
	}()
}

// Wait blocks until the background sender exits cleanly.
func (d *Dispatcher) Wait() {
	d.wg.Wait()
}

func (d *Dispatcher) run(ctx context.Context) {
	var (
		conn    net.Conn
		connKey string
	)
	closeConn := func() {
		if conn != nil {
			_ = conn.Close()
			conn = nil
			connKey = ""
		}
	}
	defer closeConn()

	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-d.queue:
			cfg := d.currentConfig()
			if !cfg.Accepts(ev.Category) {
				continue
			}
			key := fmt.Sprintf("%s://%s:%d|%s|%v|%s", cfg.Protocol, cfg.Host, cfg.Port, cfg.TLSServerName, cfg.InsecureSkipVerify, cfg.CACertPEM)
			if conn == nil || connKey != key {
				closeConn()
				dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				c, err := dialSyslog(dialCtx, cfg)
				cancel()
				if err != nil {
					d.errors.Add(1)
					d.setLastError(err)
					continue
				}
				conn = c
				connKey = key
			}
			frame := FrameMessage(cfg.Protocol, FormatRFC5424(cfg, d.hostname, d.pid, ev))
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := conn.Write(frame); err != nil {
				closeConn()
				// Retry once on a fresh connection for stale TCP/TLS sockets.
				dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				c, dialErr := dialSyslog(dialCtx, cfg)
				cancel()
				if dialErr != nil {
					d.errors.Add(1)
					d.setLastError(dialErr)
					continue
				}
				conn = c
				connKey = key
				_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, retryErr := conn.Write(frame); retryErr != nil {
					closeConn()
					d.errors.Add(1)
					d.setLastError(retryErr)
					continue
				}
			}
			d.sent.Add(1)
			d.setLastError(nil)
		}
	}
}

// SendSync delivers a single test RFC 5424 message synchronously and returns elapsed latency.
func (d *Dispatcher) SendSync(ctx context.Context, cfg obsmodel.SyslogConfig, ev obsmodel.SyslogEvent) (time.Duration, error) {
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	}
	start := time.Now()
	dialCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	conn, err := dialSyslog(dialCtx, cfg)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	frame := FrameMessage(cfg.Protocol, FormatRFC5424(cfg, d.hostname, d.pid, ev))
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(frame); err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

func dialSyslog(ctx context.Context, cfg obsmodel.SyslogConfig) (net.Conn, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port)))
	baseDialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	switch cfg.Protocol {
	case "udp":
		return baseDialer.DialContext(ctx, "udp", addr)
	case "tcp":
		return baseDialer.DialContext(ctx, "tcp", addr)
	case "tls":
		serverName := cfg.TLSServerName
		if serverName == "" {
			serverName = cfg.Host
		}
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         serverName,
			InsecureSkipVerify: cfg.InsecureSkipVerify,
		}
		if cfg.CACertPEM != "" {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(cfg.CACertPEM)) {
				return nil, fmt.Errorf("invalid Syslog CA certificate PEM")
			}
			tlsCfg.RootCAs = pool
		}
		tlsDialer := &tls.Dialer{NetDialer: baseDialer, Config: tlsCfg}
		return tlsDialer.DialContext(ctx, "tcp", addr)
	default:
		return nil, fmt.Errorf("unsupported syslog protocol %q", cfg.Protocol)
	}
}

// FormatRFC5424 encodes one event into strict RFC 5424 wire format with injection-safe SD-VALUE escaping.
func FormatRFC5424(cfg obsmodel.SyslogConfig, hostname, pid string, ev obsmodel.SyslogEvent) string {
	facility := cfg.Facility
	if facility < 0 || facility > 23 {
		facility = 16
	}
	severity := ev.Severity
	if severity < 0 || severity > 7 {
		severity = obsmodel.SyslogSeverityInfo
	}
	pri := facility*8 + severity
	ts := ev.At.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	appName := sanitizeHeaderToken(cfg.AppName, 48)
	if appName == "" {
		appName = "openvpn-admin"
	}
	host := sanitizeHeaderToken(hostname, 255)
	if host == "" {
		host = "-"
	}
	procID := sanitizeHeaderToken(pid, 128)
	if procID == "" {
		procID = "-"
	}
	msgID := sanitizeHeaderToken(ev.MsgID, 32)
	if msgID == "" {
		msgID = "-"
	}

	sd := "-"
	if len(ev.Fields) > 0 {
		keys := make([]string, 0, len(ev.Fields))
		for k := range ev.Fields {
			cleanKey := sanitizeSDName(k)
			if cleanKey != "" {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		if len(keys) > 0 {
			var sb strings.Builder
			sb.WriteByte('[')
			sb.WriteString(sdElementID)
			for _, k := range keys {
				sb.WriteByte(' ')
				sb.WriteString(sanitizeSDName(k))
				sb.WriteString(`="`)
				sb.WriteString(escapeSDValue(ev.Fields[k]))
				sb.WriteByte('"')
			}
			sb.WriteByte(']')
			sd = sb.String()
		}
	}

	msg := sanitizeMessage(ev.Message)
	return fmt.Sprintf("<%d>1 %s %s %s %s %s %s %s",
		pri,
		ts.Format(time.RFC3339Nano),
		host,
		appName,
		procID,
		msgID,
		sd,
		msg,
	)
}

// FrameMessage applies RFC 5425 octet-counting framing for TLS, newline framing for TCP, and raw datagram for UDP.
func FrameMessage(protocol, msg string) []byte {
	switch protocol {
	case "tls":
		return []byte(fmt.Sprintf("%d %s", len(msg), msg))
	case "tcp":
		return []byte(msg + "\n")
	default:
		return []byte(msg)
	}
}

func sanitizeHeaderToken(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 33 && r <= 126 {
			b.WriteRune(r)
			if b.Len() >= maxLen {
				break
			}
		}
	}
	return b.String()
}

func sanitizeSDName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 33 && r <= 126 && r != '=' && r != ' ' && r != ']' && r != '"' {
			b.WriteRune(r)
			if b.Len() >= 32 {
				break
			}
		}
	}
	return b.String()
}

func escapeSDValue(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\', '"', ']':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\r', '\n', '\t', 0:
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func sanitizeMessage(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case r < 32 || r == 127:
			continue
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}
