package port

import "time"

// Clock provides the current UTC timestamp for deterministic testing of expirations and windows.
type Clock interface {
	Now() time.Time
}

// IDGenerator produces cryptographically random hex identifiers.
type IDGenerator interface {
	NewHex(numBytes int) (string, error)
}
