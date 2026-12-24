package secretbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBoxRoundTripAndErrors(t *testing.T) {
	if _, err := New([]byte("too-short")); err == nil {
		t.Fatal("expected error for short key material")
	}
	box, err := New([]byte("0123456789abcdef-strong-master-key"))
	if err != nil {
		t.Fatal(err)
	}
	secret := "ldap-bind-secret-!@#$"
	enc, err := box.Encrypt(secret)
	if err != nil {
		t.Fatal(err)
	}
	if !IsEncrypted(enc) || strings.Contains(enc, secret) {
		t.Fatalf("unexpected ciphertext: %q", enc)
	}
	dec, err := box.Decrypt(enc)
	if err != nil || dec != secret {
		t.Fatalf("Decrypt got %q (%v), want %q", dec, err, secret)
	}

	// Plaintext passthrough for legacy compatibility.
	plain, err := box.Decrypt("legacy-plain")
	if err != nil || plain != "legacy-plain" {
		t.Fatalf("plaintext passthrough failed: %q (%v)", plain, err)
	}

	// Wrong key must fail.
	other, err := New([]byte("fedcba9876543210-different-master-key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Decrypt(enc); err == nil {
		t.Fatal("expected error decrypting with wrong key")
	}

	// LoadFile works cleanly.
	keyFile := filepath.Join(t.TempDir(), "encryption-key")
	if err := os.WriteFile(keyFile, []byte("0123456789abcdef-strong-master-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	dec2, err := loaded.Decrypt(enc)
	if err != nil || dec2 != secret {
		t.Fatalf("LoadFile decrypt mismatch: %q (%v)", dec2, err)
	}
}
