package credential

import (
	"bytes"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/goairix/openvpn/internal/infrastructure/runtime/instance"
)

func TestTLSCryptV2WrapUnwrapRoundtripAndTamperRejection(t *testing.T) {
	srvKey, err := GenerateTLSCryptV2ServerKey()
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	if len(srvKey) != TLSCryptV2ServerKeySize {
		t.Fatalf("expected 128-byte server key, got %d", len(srvKey))
	}
	srvPEM, err := EncodeTLSCryptV2ServerKeyPEM(srvKey)
	if err != nil {
		t.Fatalf("encode server key PEM: %v", err)
	}
	if !strings.Contains(string(srvPEM), "BEGIN OpenVPN tls-crypt-v2 server key") {
		t.Fatalf("unexpected server PEM header: %s", srvPEM)
	}

	meta := []byte("dev-0123456789abcdef0123456789abcdef")
	clientPEM, err := WrapTLSCryptV2ClientKey(srvKey, meta)
	if err != nil {
		t.Fatalf("wrap client key: %v", err)
	}
	if !strings.Contains(string(clientPEM), "BEGIN OpenVPN tls-crypt-v2 client key") {
		t.Fatalf("unexpected client PEM header: %s", clientPEM)
	}

	kc, gotMeta, err := UnwrapTLSCryptV2ClientKey(srvKey, clientPEM)
	if err != nil {
		t.Fatalf("unwrap client key: %v", err)
	}
	if len(kc) != TLSCryptV2ClientKeySize {
		t.Fatalf("expected 256-byte client key, got %d", len(kc))
	}
	if !bytes.Equal(gotMeta, meta) {
		t.Fatalf("metadata mismatch: got %q want %q", gotMeta, meta)
	}

	// Tampering with ciphertext must fail HMAC verification.
	blk, _ := pem.Decode(clientPEM)
	tampered := bytes.Clone(blk.Bytes)
	tampered[TLSCryptV2ClientKeySize+TLSCryptV2TagSize+5] ^= 0x01
	tamperedPEM := pem.EncodeToMemory(&pem.Block{Type: blk.Type, Bytes: tampered})
	if _, _, err := UnwrapTLSCryptV2ClientKey(srvKey, tamperedPEM); err == nil {
		t.Fatalf("expected tampered tls-crypt-v2 client key to fail verification")
	}

	// Wrong server key must fail verification.
	otherSrv, _ := GenerateTLSCryptV2ServerKey()
	if _, _, err := UnwrapTLSCryptV2ClientKey(otherSrv, clientPEM); err == nil {
		t.Fatalf("expected wrong server key to fail verification")
	}
}

func TestPKIIssueProfileWithTLSCryptV2AndExtraRemotes(t *testing.T) {
	dir := t.TempDir()
	pki, err := Open(dir)
	if err != nil {
		t.Fatalf("open pki: %v", err)
	}

	profile, err := pki.IssueProfileWithOptions("dev-0123456789abcdef0123456789abcdef", "vpn.example.com", 1194, ProfileOptions{
		Account:    true,
		Protocol:   "udp",
		MTU:        1420,
		TLSCryptV2: true,
		ExtraRemotes: []instance.RemoteEndpoint{
			{Host: "backup.example.com", Port: 443, Protocol: "tcp"},
		},
	})
	if err != nil {
		t.Fatalf("issue profile: %v", err)
	}
	for _, want := range []string{
		"<connection>\nproto udp4\nremote vpn.example.com 1194\n</connection>",
		"<connection>\nproto tcp4-client\nremote backup.example.com 443\n</connection>",
		"<tls-crypt-v2>\n-----BEGIN OpenVPN tls-crypt-v2 client key-----",
		"</tls-crypt-v2>",
		"tun-mtu 1420",
	} {
		if !strings.Contains(profile, want) {
			t.Fatalf("profile missing %q:\n%s", want, profile)
		}
	}
	if strings.Contains(profile, "\nremote vpn.example.com 1194\ntun-mtu") {
		t.Fatalf("unexpected top-level remote when ExtraRemotes are configured")
	}
	if strings.Index(profile, "</tls-crypt-v2>") > strings.Index(profile, "<connection>") {
		t.Fatalf("<tls-crypt-v2> must precede <connection> blocks for OpenVPN 2.6 compatibility:\n%s", profile)
	}
	if strings.Index(profile, "tun-mtu 1420") > strings.Index(profile, "<connection>") {
		t.Fatalf("tun-mtu must precede <connection> blocks for OpenVPN 2.6 compatibility:\n%s", profile)
	}

	// Re-downloading the same device should reuse the exact same tls-crypt-v2 client key.
	profile2, err := pki.IssueProfileWithOptions("dev-0123456789abcdef0123456789abcdef", "vpn.example.com", 1194, ProfileOptions{
		Account:    true,
		Protocol:   "udp",
		MTU:        1420,
		TLSCryptV2: true,
		ExtraRemotes: []instance.RemoteEndpoint{
			{Host: "backup.example.com", Port: 443, Protocol: "tcp"},
		},
	})
	if err != nil {
		t.Fatalf("re-issue profile: %v", err)
	}
	if profile != profile2 {
		t.Fatalf("expected deterministic re-download profile with persisted tls-crypt-v2 client key")
	}
}
