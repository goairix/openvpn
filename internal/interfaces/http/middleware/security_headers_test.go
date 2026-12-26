package middleware

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSecurityHeadersMiddleware(t *testing.T) {
	h := SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Plain HTTP: nosniff, DENY, Referrer-Policy set; HSTS omitted.
	reqHTTP := httptest.NewRequest(http.MethodGet, "/admin", nil)
	recHTTP := httptest.NewRecorder()
	h.ServeHTTP(recHTTP, reqHTTP)
	if recHTTP.Header().Get("X-Content-Type-Options") != "nosniff" ||
		recHTTP.Header().Get("X-Frame-Options") != "DENY" ||
		recHTTP.Header().Get("Referrer-Policy") != "strict-origin-when-cross-origin" {
		t.Fatalf("missing expected security headers on HTTP: %+v", recHTTP.Header())
	}
	if recHTTP.Header().Get("Strict-Transport-Security") != "" {
		t.Fatalf("unexpected HSTS on plain HTTP: %q", recHTTP.Header().Get("Strict-Transport-Security"))
	}

	// HTTPS: HSTS included.
	reqTLS := httptest.NewRequest(http.MethodGet, "https://vpn.example.com/admin", nil)
	reqTLS.TLS = &tls.ConnectionState{}
	recTLS := httptest.NewRecorder()
	h.ServeHTTP(recTLS, reqTLS)
	if recTLS.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("expected HSTS header on HTTPS response")
	}
}
