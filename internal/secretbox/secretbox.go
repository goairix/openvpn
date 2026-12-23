// Package secretbox provides authenticated AES-256-GCM encryption at rest for stored secrets.
package secretbox

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const prefix = "enc:v1:"

// Box encrypts and decrypts application secrets using AES-256-GCM.
type Box struct {
	aead cipher.AEAD
}

// New derives a 256-bit AES-GCM key from non-empty keyMaterial (at least 16 bytes after trimming).
func New(keyMaterial []byte) (*Box, error) {
	trimmed := bytes.TrimSpace(keyMaterial)
	if len(trimmed) < 16 {
		return nil, errors.New("encryption key material must be at least 16 bytes")
	}
	derived := sha256.Sum256(trimmed)
	block, err := aes.NewCipher(derived[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// LoadFile reads an encryption key file and initializes a Box.
func LoadFile(path string) (*Box, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read encryption key file: %w", err)
	}
	return New(data)
}

// IsEncrypted reports whether value carries the encrypted envelope prefix.
func IsEncrypted(value string) bool {
	return strings.HasPrefix(value, prefix)
}

// Encrypt seals plaintext into an authenticated enc:v1: envelope.
func (b *Box) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := b.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return prefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt opens an enc:v1: envelope. Values without the prefix are returned unchanged
// to preserve seamless backward compatibility with pre-encryption plaintext records.
func (b *Box) Decrypt(value string) (string, error) {
	if !IsEncrypted(value) {
		return value, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, prefix))
	if err != nil {
		return "", errors.New("invalid encrypted secret encoding")
	}
	nonceSize := b.aead.NonceSize()
	if len(raw) < nonceSize {
		return "", errors.New("truncated encrypted secret")
	}
	plain, err := b.aead.Open(nil, raw[:nonceSize], raw[nonceSize:], nil)
	if err != nil {
		return "", errors.New("decrypt secret failed: key mismatch or corrupted ciphertext")
	}
	return string(plain), nil
}
