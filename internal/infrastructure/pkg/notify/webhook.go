// Package notify delivers asynchronous, SSRF-hardened webhook alerts with per-event cooldowns.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/auth"
)

const (
	webhookQueueSize        = 128
	webhookTimeout          = 5 * time.Second
	webhookMaxResponseBytes = 4096
	webhookMaxRetries       = 3
)

// Target is one resolved outbound webhook destination with decrypted Secret in memory only.
type Target struct {
	ID     string
	Name   string
	URL    string
	Format string // generic, feishu, dingtalk, wecom, slack
	Secret string
}

// Message describes one alert occurrence.
type Message struct {
	Event       domain.AlertEvent
	Title       string
	Body        string
	Fingerprint string
	At          time.Time
}

type job struct {
	target Target
	msg    Message
}

// Dispatcher runs a bounded background worker for outbound webhooks with per-event cooldown deduplication.
type Dispatcher struct {
	NetOpts auth.NetGuardOptions
	Now     func() time.Time

	clientOnce sync.Once
	client     *http.Client

	queue chan job
	mu    sync.Mutex
	sent  map[string]time.Time
	wg    sync.WaitGroup
}

// NewDispatcher creates a webhook dispatcher protected by SSRF and redirect restrictions.
func NewDispatcher(opts auth.NetGuardOptions) *Dispatcher {
	if opts.Timeout <= 0 {
		opts.Timeout = webhookTimeout
	}
	return &Dispatcher{
		NetOpts: opts,
		Now:     time.Now,
		queue:   make(chan job, webhookQueueSize),
		sent:    make(map[string]time.Time),
	}
}

func (d *Dispatcher) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// Start runs the background delivery worker until ctx is cancelled.
func (d *Dispatcher) Start(ctx context.Context) {
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case item := <-d.queue:
				d.deliverWithRetry(ctx, item.target, item.msg)
			}
		}
	}()
}

// Wait blocks until the background worker has exited after ctx cancellation.
func (d *Dispatcher) Wait() {
	d.wg.Wait()
}

// CooldownFor returns the deduplication window for an alert event.
func CooldownFor(event domain.AlertEvent) time.Duration {
	switch event {
	case domain.AlertCertExpiring, domain.AlertReviewDueSoon, domain.AlertReviewOverdue:
		return 24 * time.Hour
	case domain.AlertSecurityAnomaly:
		return 15 * time.Minute
	case domain.AlertSiteHAFailover, domain.AlertBackupFailed:
		return 0
	case domain.AlertAdminRoleChanged, domain.AlertAccessRequestNew, domain.AlertAccessRequestDecide, domain.AlertReviewStarted:
		return 0
	default:
		return 5 * time.Minute
	}
}

// Enqueue schedules delivery to each target respecting per-event deduplication cooldowns.
func (d *Dispatcher) Enqueue(targets []Target, msg Message) {
	if len(targets) == 0 {
		return
	}
	if msg.At.IsZero() {
		msg.At = d.now().UTC()
	}
	cooldown := CooldownFor(msg.Event)
	now := d.now()
	for _, target := range targets {
		if cooldown > 0 && !d.allowCooldown(target.ID, msg.Event, msg.Fingerprint, cooldown, now) {
			continue
		}
		select {
		case d.queue <- job{target: target, msg: msg}:
		default:
			log.Printf("webhook alert queue full; dropping %s for %s", msg.Event, target.ID)
		}
	}
}

func (d *Dispatcher) allowCooldown(targetID string, event domain.AlertEvent, fingerprint string, cooldown time.Duration, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := targetID + "\x00" + string(event) + "\x00" + fingerprint
	if last, ok := d.sent[key]; ok && now.Sub(last) < cooldown {
		return false
	}
	if len(d.sent) >= 2048 {
		for k, ts := range d.sent {
			if now.Sub(ts) > 24*time.Hour {
				delete(d.sent, k)
			}
		}
		if len(d.sent) >= 2048 {
			var oldestKey string
			var oldestTime time.Time
			for k, ts := range d.sent {
				if oldestKey == "" || ts.Before(oldestTime) {
					oldestKey, oldestTime = k, ts
				}
			}
			if oldestKey != "" {
				delete(d.sent, oldestKey)
			}
		}
	}
	d.sent[key] = now
	return true
}

func (d *Dispatcher) deliverWithRetry(ctx context.Context, target Target, msg Message) {
	backoff := 100 * time.Millisecond
	for attempt := 0; attempt < webhookMaxRetries; attempt++ {
		if _, _, err := d.SendSync(ctx, target, msg); err == nil {
			return
		}
		if attempt == webhookMaxRetries-1 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			backoff *= 3
		}
	}
}

// SendSync delivers a single webhook request synchronously (used by test-alert and worker).
func (d *Dispatcher) SendSync(ctx context.Context, target Target, msg Message) (int, time.Duration, error) {
	if _, err := auth.ValidateOutboundURLWithOptions(target.URL, d.NetOpts); err != nil {
		return 0, 0, err
	}
	if msg.At.IsZero() {
		msg.At = d.now().UTC()
	}
	payload, headers, err := buildPayload(target, msg)
	if err != nil {
		return 0, 0, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, webhookTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, target.URL, bytes.NewReader(payload))
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "GoAirix-OpenVPN-Alert/1.0")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	start := time.Now()
	d.clientOnce.Do(func() {
		d.client = auth.SafeHTTPClient(d.NetOpts)
	})
	resp, err := d.client.Do(req)
	latency := time.Since(start)
	if err != nil {
		return 0, latency, err
	}
	defer resp.Body.Close()
	_, _ = auth.ReadBounded(resp.Body, webhookMaxResponseBytes)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, latency, fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, latency, nil
}

// ValidFormat reports whether format is a supported webhook payload dialect.
func ValidFormat(format string) bool {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "generic", "feishu", "dingtalk", "wecom", "slack":
		return true
	default:
		return false
	}
}

// ValidEvent reports whether event is a known subscribable AlertEvent.
func ValidEvent(event domain.AlertEvent) bool {
	switch event {
	case domain.AlertPolicyPublishFailed,
		domain.AlertDeviceIsolated,
		domain.AlertGatewayUnhealthy,
		domain.AlertCertExpiring,
		domain.AlertLDAPSyncFailed,
		domain.AlertAdminRoleChanged:
		return true
	default:
		return false
	}
}

func buildPayload(target Target, msg Message) ([]byte, map[string]string, error) {
	headers := make(map[string]string)
	ts := msg.At.UTC().Format(time.RFC3339)
	text := fmt.Sprintf("[%s] %s\n%s\n时间：%s", msg.Event, msg.Title, msg.Body, ts)

	var body any
	switch strings.ToLower(strings.TrimSpace(target.Format)) {
	case "feishu":
		m := map[string]any{
			"msg_type": "text",
			"content":  map[string]string{"text": text},
		}
		if target.Secret != "" {
			unixStr := strconv.FormatInt(msg.At.Unix(), 10)
			signKey := unixStr + "\n" + target.Secret
			mac := hmac.New(sha256.New, []byte(signKey))
			m["timestamp"] = unixStr
			m["sign"] = base64.StdEncoding.EncodeToString(mac.Sum(nil))
		}
		body = m
	case "dingtalk", "wecom":
		body = map[string]any{
			"msgtype": "text",
			"text":    map[string]string{"content": text},
		}
	case "slack":
		body = map[string]any{"text": text}
	default:
		body = map[string]any{
			"event":       msg.Event,
			"title":       msg.Title,
			"body":        msg.Body,
			"fingerprint": msg.Fingerprint,
			"timestamp":   ts,
		}
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, nil, err
	}
	if target.Secret != "" {
		mac := hmac.New(sha256.New, []byte(target.Secret))
		_, _ = mac.Write(encoded)
		headers["X-Webhook-Signature"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	return encoded, headers, nil
}
