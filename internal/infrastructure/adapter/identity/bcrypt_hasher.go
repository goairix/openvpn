// Package identity provides infrastructure adapters for bcrypt password hashing and LDAP directory transport.
package identity

import (
	"golang.org/x/crypto/bcrypt"

	idport "github.com/goairix/openvpn/internal/domain/identity/port"
)

// dummyHash keeps unknown-username authentication on the same bcrypt cost curve.
const dummyHash = "$2a$10$C6UzMDM.H6dfI/f/IKcEe.5UjXN3tiKqLuFt7Xa3F5SjDLqLMnRSe"

type bcryptHasher struct{}

var _ idport.PasswordHasher = (*bcryptHasher)(nil)

// NewBcryptHasher returns a PasswordHasher backed by golang.org/x/crypto/bcrypt.
func NewBcryptHasher() idport.PasswordHasher {
	return bcryptHasher{}
}

func (bcryptHasher) Hash(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(hash), err
}

func (bcryptHasher) Verify(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func (bcryptHasher) VerifyDummy(password string) {
	_ = bcrypt.CompareHashAndPassword([]byte(dummyHash), []byte(password))
}
