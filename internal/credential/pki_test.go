package credential

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIssue(t *testing.T) {
	dir := t.TempDir()
	pki, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := pki.Issue("device-a", "vpn.example.test", 1194)
	if err != nil || !strings.Contains(profile, "<key>") || !strings.Contains(profile, "remote vpn.example.test 1194") {
		t.Fatalf("profile not issued: %v", err)
	}
	profile2, err := pki.Issue("device-a", "vpn.example.test", 1194)
	if err != nil || profile2 != profile {
		t.Fatal("repeated issue replaced device identity")
	}
	if err := pki.Revoke("device-a"); err != nil {
		t.Fatal(err)
	}
	crl, err := os.ReadFile(filepath.Join(dir, "crl.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(crl)
	if block == nil {
		t.Fatal("invalid CRL PEM")
	}
	list, err := x509.ParseRevocationList(block.Bytes)
	if err != nil || len(list.RevokedCertificateEntries) != 1 {
		t.Fatalf("invalid CRL: %v", err)
	}
	if _, err := pki.Issue("device-a", "vpn.example.test", 1194); err == nil {
		t.Fatal("reissued revoked identity")
	}
}
