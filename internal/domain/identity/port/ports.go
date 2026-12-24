// Package port defines outbound infrastructure ports for password hashing and LDAP directory transport.
package port

import (
	"context"

	"github.com/goairix/openvpn/internal/domain/identity/model"
)

// PasswordHasher hashes and verifies local account passwords.
type PasswordHasher interface {
	Hash(password string) (string, error)
	Verify(hash, password string) bool
	VerifyDummy(password string)
}

// LDAPSource validates LDAP configuration and performs remote directory fetches and user authentication.
type LDAPSource interface {
	Validate(cfg model.LDAPConfig) error
	Fetch(ctx context.Context, cfg model.LDAPConfig) (model.DirectorySnapshot, error)
	Authenticate(ctx context.Context, cfg model.LDAPConfig, username, externalID, password string) error
}
