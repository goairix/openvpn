package http

import (
	"bytes"
	"strings"
	"testing"
)

func TestFilteredHTTPErrorLogSuppressesScannerNoiseKeepsRealErrors(t *testing.T) {
	var buf bytes.Buffer
	logger := newFilteredHTTPErrorLog(&buf)

	// Benign scanner probes must be dropped.
	logger.Print(`http: TLS handshake error from 113.232.134.164:37154: tls: client offered only unsupported versions: [302 301]`)
	logger.Print(`http: TLS handshake error from 113.232.134.164:37146: tls: client requested unsupported application protocols (["spdy/1"])`)
	logger.Print(`http: TLS handshake error from 113.232.134.164:37166: tls: no cipher suite supported by both client and server`)
	logger.Print(`http: TLS handshake error from 34.96.44.172:27658: read tcp 172.16.10.80:443->34.96.44.172:27658: read: connection reset by peer`)
	logger.Print(`http: TLS handshake error from 1.2.3.4:1234: EOF`)

	if buf.Len() != 0 {
		t.Fatalf("expected scanner TLS noise to be suppressed, got: %q", buf.String())
	}

	// Genuine server errors (cert reload error, panic, etc.) must still be logged.
	logger.Print(`http: TLS handshake error from 10.0.0.2:443: open /etc/openvpn-management/admin.crt: permission denied`)
	logger.Print(`http: panic serving 10.0.0.2:5555: runtime error: invalid memory address`)

	out := buf.String()
	if !strings.Contains(out, "permission denied") || !strings.Contains(out, "panic serving") {
		t.Fatalf("expected real server errors to be preserved, got: %q", out)
	}
}
