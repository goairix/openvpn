package port

import authmodel "github.com/goairix/openvpn/internal/domain/auth/model"

// WebAuthnVerifier cryptographically validates WebAuthn Level 2 registration and assertion responses.
type WebAuthnVerifier interface {
	VerifyRegistration(expectedChallenge, expectedOrigin, rpID, clientDataJSONB64, attestationObjectB64 string) (authmodel.VerifiedPasskeyRegistration, error)
	VerifyAssertion(expectedChallenge, expectedOrigin, rpID, clientDataJSONB64, authenticatorDataB64, signatureB64, publicKeyCOSEB64 string, storedSignCount uint32) (uint32, error)
}
