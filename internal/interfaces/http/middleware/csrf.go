package middleware

import (
	"crypto/subtle"
	"net/http"
)

// ValidateCSRF checks the request X-CSRF-Token header in constant time against expected.
func ValidateCSRF(expected, provided string) bool {
	if expected == "" || provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(provided)) == 1
}

// ValidateSameOrigin verifies that any browser-supplied Origin header matches r.Host.
func ValidateSameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	return origin == "https://"+r.Host || origin == "http://"+r.Host
}
