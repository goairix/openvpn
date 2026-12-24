package auth

import (
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authport "github.com/goairix/openvpn/internal/domain/auth/port"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/webauthn"
)

// WebAuthnAdapter adapts pkg/webauthn to domain/auth/port.WebAuthnVerifier.
type WebAuthnAdapter struct{}

var _ authport.WebAuthnVerifier = (*WebAuthnAdapter)(nil)

// NewWebAuthnAdapter constructs a WebAuthnAdapter.
func NewWebAuthnAdapter() authport.WebAuthnVerifier {
	return WebAuthnAdapter{}
}

func (WebAuthnAdapter) VerifyRegistration(expectedChallenge, expectedOrigin, rpID, clientDataJSONB64, attestationObjectB64 string) (authmodel.VerifiedPasskeyRegistration, error) {
	res, err := webauthn.VerifyRegistration(expectedChallenge, expectedOrigin, rpID, clientDataJSONB64, attestationObjectB64)
	if err != nil {
		return authmodel.VerifiedPasskeyRegistration{}, err
	}
	return authmodel.VerifiedPasskeyRegistration{
		CredentialID:  res.CredentialID,
		PublicKeyCOSE: res.PublicKeyCOSE,
		Algorithm:     res.Algorithm,
		SignCount:     res.SignCount,
	}, nil
}

func (WebAuthnAdapter) VerifyAssertion(expectedChallenge, expectedOrigin, rpID, clientDataJSONB64, authenticatorDataB64, signatureB64, publicKeyCOSEB64 string, storedSignCount uint32) (uint32, error) {
	return webauthn.VerifyAssertion(expectedChallenge, expectedOrigin, rpID, clientDataJSONB64, authenticatorDataB64, signatureB64, publicKeyCOSEB64, storedSignCount)
}
