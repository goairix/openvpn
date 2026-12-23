package admin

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

func writeTestTLSFiles(t *testing.T, certPath, keyPath, cn string, serial int64, modTime time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyBytes, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes}), 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(certPath, modTime, modTime)
	_ = os.Chtimes(keyPath, modTime, modTime)
}

func TestCertReloaderHotReload(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	t0 := time.Now().Add(-time.Minute).Truncate(time.Second)

	writeTestTLSFiles(t, certPath, keyPath, "first.example.com", 101, t0)
	reloader, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	reloader.checkInterval = 0

	cert1, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf1, err := x509.ParseCertificate(cert1.Certificate[0])
	if err != nil || leaf1.Subject.CommonName != "first.example.com" {
		t.Fatalf("expected first.example.com, got %v (%v)", leaf1.Subject.CommonName, err)
	}

	// Replace with second certificate pair; must hot reload.
	writeTestTLSFiles(t, certPath, keyPath, "second.example.com", 202, t0.Add(10*time.Second))
	cert2, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf2, err := x509.ParseCertificate(cert2.Certificate[0])
	if err != nil || leaf2.Subject.CommonName != "second.example.com" {
		t.Fatalf("expected second.example.com after reload, got %v (%v)", leaf2.Subject.CommonName, err)
	}

	// Corrupt key file; reloader must keep serving the previously valid certificate.
	if err := os.WriteFile(keyPath, []byte("corrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(keyPath, t0.Add(20*time.Second), t0.Add(20*time.Second))
	cert3, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf3, err := x509.ParseCertificate(cert3.Certificate[0])
	if err != nil || leaf3.Subject.CommonName != "second.example.com" {
		t.Fatalf("expected fallback to second.example.com on corrupted reload, got %v (%v)", leaf3.Subject.CommonName, err)
	}
}
