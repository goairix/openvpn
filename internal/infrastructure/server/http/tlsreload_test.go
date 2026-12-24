package http

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeSelfSignedCert(t *testing.T, certPath, keyPath, cn string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
}

func TestCertReloaderReloadsAndFallsBackOnInvalidFile(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")

	writeSelfSignedCert(t, certPath, keyPath, "first.example")
	reloader, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}
	reloader.checkInterval = 0

	first, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate first: %v", err)
	}
	parsed1, _ := x509.ParseCertificate(first.Certificate[0])
	if parsed1.Subject.CommonName != "first.example" {
		t.Fatalf("expected CN first.example, got %q", parsed1.Subject.CommonName)
	}

	// Replace with second valid cert and bump mtime.
	writeSelfSignedCert(t, certPath, keyPath, "second.example")
	future := time.Now().Add(10 * time.Second)
	_ = os.Chtimes(certPath, future, future)
	_ = os.Chtimes(keyPath, future, future)

	second, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate second: %v", err)
	}
	parsed2, _ := x509.ParseCertificate(second.Certificate[0])
	if parsed2.Subject.CommonName != "second.example" {
		t.Fatalf("expected reloaded CN second.example, got %q", parsed2.Subject.CommonName)
	}

	// Corrupt cert file: must fall back to previous valid cert without error.
	_ = os.WriteFile(certPath, []byte("corrupted"), 0o600)
	future2 := future.Add(10 * time.Second)
	_ = os.Chtimes(certPath, future2, future2)
	fallback, err := reloader.GetCertificate(nil)
	if err != nil || fallback == nil {
		t.Fatalf("expected fallback cert, got err=%v", err)
	}
	parsed3, _ := x509.ParseCertificate(fallback.Certificate[0])
	if parsed3.Subject.CommonName != "second.example" {
		t.Fatalf("expected previous CN second.example on corrupt reload, got %q", parsed3.Subject.CommonName)
	}
}

func TestValidateListeners(t *testing.T) {
	if err := ValidateListener("127.0.0.1:8080", "", ""); err != nil {
		t.Fatalf("loopback without TLS should pass: %v", err)
	}
	if err := ValidateListener("0.0.0.0:8080", "", ""); err == nil {
		t.Fatalf("non-loopback without TLS must fail")
	}
	if err := ValidateMetricsListener("127.0.0.1:9090", ""); err != nil {
		t.Fatalf("loopback metrics without token should pass: %v", err)
	}
	if err := ValidateMetricsListener("0.0.0.0:9090", ""); err == nil {
		t.Fatalf("non-loopback metrics without token must fail")
	}
	if err := ValidateMetricsListener("0.0.0.0:9090", "0123456789abcdef"); err != nil {
		t.Fatalf("non-loopback metrics with token should pass: %v", err)
	}
}
