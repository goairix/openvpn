// Package shared provides infrastructure adapters for cross-domain shared ports.
package shared

import (
	"errors"

	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/secretbox"
)

type secretCipherAdapter struct {
	box *secretbox.Box
}

var _ sharedport.SecretCipher = (*secretCipherAdapter)(nil)

// NewSecretCipher adapts an optional *secretbox.Box to shared/port.SecretCipher.
// A nil box is valid and reports Configured() == false.
func NewSecretCipher(box *secretbox.Box) sharedport.SecretCipher {
	return &secretCipherAdapter{box: box}
}

func (a *secretCipherAdapter) Configured() bool {
	return a != nil && a.box != nil
}

func (a *secretCipherAdapter) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	if !a.Configured() {
		return "", errors.New("encryption master key is not configured")
	}
	return a.box.Encrypt(plaintext)
}

func (a *secretCipherAdapter) Decrypt(value string) (string, error) {
	if !secretbox.IsEncrypted(value) {
		return value, nil
	}
	if !a.Configured() {
		return "", errors.New("encryption master key is not configured")
	}
	return a.box.Decrypt(value)
}

func (a *secretCipherAdapter) IsEncrypted(value string) bool {
	return secretbox.IsEncrypted(value)
}
