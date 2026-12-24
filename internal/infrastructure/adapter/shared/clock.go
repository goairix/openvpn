package shared

import (
	"crypto/rand"
	"encoding/hex"
	"time"

	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

type systemClock struct{}

// NewSystemClock returns a Clock backed by time.Now().UTC().
func NewSystemClock() sharedport.Clock {
	return systemClock{}
}

func (systemClock) Now() time.Time {
	return time.Now().UTC()
}

type cryptoIDGenerator struct{}

// NewCryptoIDGenerator returns an IDGenerator backed by crypto/rand.
func NewCryptoIDGenerator() sharedport.IDGenerator {
	return cryptoIDGenerator{}
}

func (cryptoIDGenerator) NewHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
