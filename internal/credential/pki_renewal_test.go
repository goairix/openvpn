package credential

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRenewServerCertIfNeeded(t *testing.T) {
	dir := t.TempDir()
	pki, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Fresh 825-day cert must not renew with a 90-day threshold.
	renewed, err := pki.RenewServerCertIfNeeded(ServerCertRenewalWindow)
	if err != nil || renewed {
		t.Fatalf("fresh cert should not renew: renewed=%v err=%v", renewed, err)
	}

	// Replace server cert with one expiring in 10 days.
	state, err := pki.read()
	if err != nil {
		t.Fatal(err)
	}
	shortLived, err := generate("openvpn", state.CA, false, 10*24*time.Hour, x509.ExtKeyUsageServerAuth)
	if err != nil {
		t.Fatal(err)
	}
	state.Server = shortLived
	if err := pki.save(state); err != nil {
		t.Fatal(err)
	}

	renewed, err = pki.RenewServerCertIfNeeded(ServerCertRenewalWindow)
	if err != nil || !renewed {
		t.Fatalf("expiring server cert should renew: renewed=%v err=%v", renewed, err)
	}
	expiry, err := pki.ServerCertExpiry()
	if err != nil {
		t.Fatal(err)
	}
	if time.Until(expiry) < 800*24*time.Hour {
		t.Fatalf("expected renewed cert validity > 800d, got %v", time.Until(expiry))
	}

	// On-disk server.crt must match the renewed certificate.
	pemBytes, err := os.ReadFile(filepath.Join(dir, "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("invalid server.crt PEM")
	}
	diskCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !diskCert.NotAfter.Equal(expiry) {
		t.Fatalf("disk server.crt mismatch: disk=%v state=%v err=%v", diskCert.NotAfter, expiry, err)
	}
}

func TestAccountProfileEarlyRenewalAndExpiryQuery(t *testing.T) {
	dir := t.TempDir()
	pki, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	first, err := pki.IssueAccount("dev-early-test", "vpn.example.com", 1194)
	if err != nil {
		t.Fatal(err)
	}
	second, err := pki.IssueAccount("dev-early-test", "vpn.example.com", 1194)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("fresh account cert (>30d remaining) should be reused without rotating")
	}

	expiry, ok, err := pki.DeviceCertExpiry("dev-early-test")
	if err != nil || !ok || time.Until(expiry) < 350*24*time.Hour {
		t.Fatalf("unexpected fresh device expiry: expiry=%v ok=%v err=%v", expiry, ok, err)
	}

	// Simulate cert with 15 days left (< 30-day renewal window).
	state, err := pki.read()
	if err != nil {
		t.Fatal(err)
	}
	expiring, err := generate("dev-early-test", state.CA, false, 15*24*time.Hour, x509.ExtKeyUsageClientAuth)
	if err != nil {
		t.Fatal(err)
	}
	expiring.AccountProfile = true
	state.Devices["dev-early-test"] = expiring
	if err := pki.save(state); err != nil {
		t.Fatal(err)
	}

	rotated, err := pki.IssueAccount("dev-early-test", "vpn.example.com", 1194)
	if err != nil {
		t.Fatal(err)
	}
	if rotated == first || !strings.Contains(rotated, "<cert>") {
		t.Fatal("expiring account cert (<30d remaining) should be re-issued automatically")
	}
	newExpiry, ok, err := pki.DeviceCertExpiry("dev-early-test")
	if err != nil || !ok || time.Until(newExpiry) < 350*24*time.Hour {
		t.Fatalf("expected renewed device cert > 350d, got %v (ok=%v err=%v)", newExpiry, ok, err)
	}

	// Revoking the device must place BOTH the superseded cert serial and new cert serial in crl.pem.
	oldCert, err := x509.ParseCertificate(expiring.Cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.Revoke("dev-early-test"); err != nil {
		t.Fatal(err)
	}
	crlPEM, err := os.ReadFile(filepath.Join(dir, "crl.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(crlPEM)
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	foundOld := false
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(oldCert.SerialNumber) == 0 {
			foundOld = true
		}
	}
	if !foundOld || len(crl.RevokedCertificateEntries) < 2 {
		t.Fatalf("expected both superseded and new cert serials in CRL, got %d entries (foundOld=%v)", len(crl.RevokedCertificateEntries), foundOld)
	}
}
