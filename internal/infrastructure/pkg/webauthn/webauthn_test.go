package webauthn_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/goairix/openvpn/internal/infrastructure/pkg/webauthn"
)

func cborHead(major byte, n uint64) []byte {
	base := major << 5
	switch {
	case n < 24:
		return []byte{base | byte(n)}
	case n < 256:
		return []byte{base | 24, byte(n)}
	case n < 65536:
		b := make([]byte, 3)
		b[0] = base | 25
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		return b
	default:
		b := make([]byte, 5)
		b[0] = base | 26
		binary.BigEndian.PutUint32(b[1:], uint32(n))
		return b
	}
}

func cborInt(v int64) []byte {
	if v >= 0 {
		return cborHead(0, uint64(v))
	}
	return cborHead(1, uint64(-1-v))
}

func cborBytes(b []byte) []byte {
	return append(cborHead(2, uint64(len(b))), b...)
}

func cborText(s string) []byte {
	return append(cborHead(3, uint64(len(s))), []byte(s)...)
}

func encodeES256COSE(pub *ecdsa.PublicKey) []byte {
	var buf bytes.Buffer
	buf.Write(cborHead(5, 5)) // map of 5 entries
	buf.Write(cborInt(1))
	buf.Write(cborInt(2)) // kty: EC2
	buf.Write(cborInt(3))
	buf.Write(cborInt(webauthn.AlgES256))
	buf.Write(cborInt(-1))
	buf.Write(cborInt(1)) // crv: P-256
	buf.Write(cborInt(-2))
	buf.Write(cborBytes(pub.X.FillBytes(make([]byte, 32))))
	buf.Write(cborInt(-3))
	buf.Write(cborBytes(pub.Y.FillBytes(make([]byte, 32))))
	return buf.Bytes()
}

func encodeEd25519COSE(pub ed25519.PublicKey) []byte {
	var buf bytes.Buffer
	buf.Write(cborHead(5, 4))
	buf.Write(cborInt(1))
	buf.Write(cborInt(1)) // kty: OKP
	buf.Write(cborInt(3))
	buf.Write(cborInt(webauthn.AlgEdDSA))
	buf.Write(cborInt(-1))
	buf.Write(cborInt(6)) // crv: Ed25519
	buf.Write(cborInt(-2))
	buf.Write(cborBytes(pub))
	return buf.Bytes()
}

func buildAttestationObject(rpID string, credID, coseKey []byte, signCount uint32) string {
	var authData bytes.Buffer
	rpHash := sha256.Sum256([]byte(rpID))
	authData.Write(rpHash[:])
	authData.WriteByte(0x41) // UP + AT
	_ = binary.Write(&authData, binary.BigEndian, signCount)
	authData.Write(make([]byte, 16)) // AAGUID
	_ = binary.Write(&authData, binary.BigEndian, uint16(len(credID)))
	authData.Write(credID)
	authData.Write(coseKey)

	var att bytes.Buffer
	att.Write(cborHead(5, 3))
	att.Write(cborText("fmt"))
	att.Write(cborText("none"))
	att.Write(cborText("attStmt"))
	att.Write(cborHead(5, 0))
	att.Write(cborText("authData"))
	att.Write(cborBytes(authData.Bytes()))
	return base64.RawURLEncoding.EncodeToString(att.Bytes())
}

func TestWebAuthnES256AndEd25519CeremoniesAndSecurityChecks(t *testing.T) {
	const (
		rpID      = "vpn.example.com"
		origin    = "https://vpn.example.com"
		challenge = "test-challenge-base64url-0123456789"
	)

	// --- ES256 (P-256) ---
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credID := []byte("cred-es256-0001")
	regCD, _ := json.Marshal(map[string]string{"type": "webauthn.create", "challenge": challenge, "origin": origin})
	regCDB64 := base64.RawURLEncoding.EncodeToString(regCD)
	attB64 := buildAttestationObject(rpID, credID, encodeES256COSE(&ecKey.PublicKey), 1)

	reg, err := webauthn.VerifyRegistration(challenge, origin, rpID, regCDB64, attB64)
	if err != nil {
		t.Fatalf("VerifyRegistration ES256 failed: %v", err)
	}
	if reg.Algorithm != webauthn.AlgES256 || reg.SignCount != 1 {
		t.Fatalf("unexpected ES256 registration: %+v", reg)
	}

	// Origin mismatch must fail.
	if _, err := webauthn.VerifyRegistration(challenge, "https://evil.example.com", rpID, regCDB64, attB64); err == nil {
		t.Fatalf("expected origin mismatch to fail")
	}

	// Assertion with incremented signCount = 2 succeeds.
	getCD, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": challenge, "origin": origin})
	getCDB64 := base64.RawURLEncoding.EncodeToString(getCD)
	var assertAuth bytes.Buffer
	rpHash := sha256.Sum256([]byte(rpID))
	assertAuth.Write(rpHash[:])
	assertAuth.WriteByte(0x05) // UP + UV
	_ = binary.Write(&assertAuth, binary.BigEndian, uint32(2))
	cdHash := sha256.Sum256(getCD)
	signed := append(bytes.Clone(assertAuth.Bytes()), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, ecKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	authB64 := base64.RawURLEncoding.EncodeToString(assertAuth.Bytes())
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)

	newCount, err := webauthn.VerifyAssertion(challenge, origin, rpID, getCDB64, authB64, sigB64, reg.PublicKeyCOSE, 1)
	if err != nil || newCount != 2 {
		t.Fatalf("VerifyAssertion ES256 failed: count=%d err=%v", newCount, err)
	}

	// Cloned key (signCount did not advance: 2 <= 2) must fail!
	if _, err := webauthn.VerifyAssertion(challenge, origin, rpID, getCDB64, authB64, sigB64, reg.PublicKeyCOSE, 2); err == nil {
		t.Fatalf("expected cloned signCount to be rejected")
	}

	// --- Ed25519 (EdDSA) ---
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edAtt := buildAttestationObject(rpID, []byte("cred-ed25519-01"), encodeEd25519COSE(edPub), 0)
	edReg, err := webauthn.VerifyRegistration(challenge, origin, rpID, regCDB64, edAtt)
	if err != nil || edReg.Algorithm != webauthn.AlgEdDSA {
		t.Fatalf("VerifyRegistration Ed25519 failed: %+v err=%v", edReg, err)
	}
	var edAuth bytes.Buffer
	edAuth.Write(rpHash[:])
	edAuth.WriteByte(0x05)
	_ = binary.Write(&edAuth, binary.BigEndian, uint32(0)) // software passkeys often use 0/0 signCount
	edSigned := append(bytes.Clone(edAuth.Bytes()), cdHash[:]...)
	edSig := ed25519.Sign(edPriv, edSigned)
	if _, err := webauthn.VerifyAssertion(
		challenge, origin, rpID, getCDB64,
		base64.RawURLEncoding.EncodeToString(edAuth.Bytes()),
		base64.RawURLEncoding.EncodeToString(edSig),
		edReg.PublicKeyCOSE, 0,
	); err != nil {
		t.Fatalf("VerifyAssertion Ed25519 failed: %v", err)
	}
}
