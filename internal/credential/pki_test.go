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
	state, err := pki.read()
	if err != nil {
		t.Fatal(err)
	}
	device := state.Devices["device-a"]
	device.DeliverUntil = time.Now().Add(-time.Minute)
	state.Devices["device-a"] = device
	if err := pki.save(state); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.Issue("device-a", "vpn.example.test", 1194); err == nil {
		t.Fatal("expired device profile delivered")
	}
	if err := pki.PurgeExpiredDelivery(); err != nil {
		t.Fatal(err)
	}
	state, err = pki.read()
	if err != nil || len(state.Devices["device-a"].Key) != 0 || len(state.Devices["device-a"].Cert) == 0 {
		t.Fatalf("expired device private key was not removed: %v", err)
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

func TestAccountProfileRemainsDownloadable(t *testing.T) {
	dir := t.TempDir()
	pki, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	first, err := pki.IssueAccount("dev-account", "vpn.example.test", 1194)
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.PurgeExpiredDelivery(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	next, err := reopened.IssueAccount("dev-account", "vpn.example.test", 1194)
	if err != nil || first != next {
		t.Fatalf("account profile did not persist: %v", err)
	}
	tcp, err := reopened.IssueProfile("dev-account", "tcp.example.test", 443, true, "tcp", 1400)
	if err != nil || !strings.Contains(first, "\nproto udp4\n") || !strings.Contains(tcp, "\nproto tcp4-client\nremote tcp.example.test 443\ntun-mtu 1400\n") {
		t.Fatalf("profile does not reflect transport settings: %v", err)
	}
	_, originalIdentity, _ := strings.Cut(first, "<ca>")
	_, exportedIdentity, _ := strings.Cut(tcp, "<ca>")
	if originalIdentity != exportedIdentity {
		t.Fatal("transport change rotated the account identity")
	}
	if err := reopened.Revoke("dev-account"); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.IssueAccount("dev-account", "vpn.example.test", 1194); err == nil {
		t.Fatal("revoked account profile downloaded")
	}
}
