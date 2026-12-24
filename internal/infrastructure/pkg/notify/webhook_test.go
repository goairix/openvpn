package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/auth"
)

func TestDispatcherHMACCooldownAndNoRedirect(t *testing.T) {
	var hits atomic.Int32
	var lastSig string
	var lastBody []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://127.0.0.1/internal", http.StatusFound)
			return
		}
		lastSig = r.Header.Get("X-Webhook-Signature")
		lastBody, _ = io.ReadAll(r.Body)
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	d := NewDispatcher(auth.NetGuardOptions{
		AllowPrivate:  true,
		AllowLoopback: true,
		TLSConfig:     srv.Client().Transport.(*http.Transport).TLSClientConfig,
	})
	d.Now = func() time.Time { return now }

	// Synchronous send verifies HMAC signature.
	target := Target{ID: "w1", Name: "Ops", URL: srv.URL + "/hook", Format: "generic", Secret: "my-secret"}
	status, _, err := d.SendSync(context.Background(), target, Message{
		Event:       domain.AlertPolicyPublishFailed,
		Title:       "策略发布失败",
		Body:        "gateway timeout",
		Fingerprint: "v5",
		At:          now,
	})
	if err != nil || status != http.StatusOK {
		t.Fatalf("SendSync: status=%d err=%v", status, err)
	}
	mac := hmac.New(sha256.New, []byte("my-secret"))
	_, _ = mac.Write(lastBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if lastSig != wantSig {
		t.Fatalf("HMAC mismatch: got %q want %q", lastSig, wantSig)
	}

	// Redirect target must be rejected (HTTP 302 is not 2xx and never followed).
	redirTarget := Target{ID: "w2", Name: "Redir", URL: srv.URL + "/redirect", Format: "generic"}
	if status, _, err := d.SendSync(context.Background(), redirTarget, Message{Event: domain.AlertGatewayUnhealthy, Title: "t"}); err == nil || status != http.StatusFound {
		t.Fatalf("expected 302 rejected without following, got status=%d err=%v", status, err)
	}

	// cert.expiring has a 24h cooldown: enqueueing twice inside 24h delivers only once.
	hits.Store(0)
	ctx, cancel := context.WithCancel(context.Background())
	d.Start(ctx)
	d.Enqueue([]Target{target}, Message{Event: domain.AlertCertExpiring, Title: "证书即将过期", Fingerprint: "server-cert", At: now})
	d.Enqueue([]Target{target}, Message{Event: domain.AlertCertExpiring, Title: "证书即将过期", Fingerprint: "server-cert", At: now.Add(time.Hour)})
	deadline := time.Now().Add(2 * time.Second)
	for hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	d.Wait()
	if hits.Load() != 1 {
		t.Fatalf("expected 1 delivery under 24h cert cooldown, got %d", hits.Load())
	}
}
