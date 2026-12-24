// Package webauthn implements pure-Go WebAuthn Level 2 (FIDO2 / Passkeys) registration and
// assertion verification with a bounded RFC 8949 CBOR decoder and COSE ES256/RS256/EdDSA verifiers.
package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

const (
	// COSE algorithm identifiers supported by WebAuthn Level 2 authenticators.
	AlgES256 = -7   // ECDSA w/ SHA-256 on P-256
	AlgEdDSA = -8   // Ed25519
	AlgRS256 = -257 // RSASSA-PKCS1-v1_5 w/ SHA-256

	flagUserPresent  = 0x01
	flagAttestedData = 0x40
)

// VerifiedRegistration holds the extracted public credential material after registration verification.
type VerifiedRegistration struct {
	CredentialID  string
	PublicKeyCOSE string
	Algorithm     int
	SignCount     uint32
}

type clientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

// VerifyRegistration validates a WebAuthn Level 2 create ceremony and extracts the COSE public key.
func VerifyRegistration(expectedChallenge, expectedOrigin, rpID, clientDataJSONB64, attestationObjectB64 string) (VerifiedRegistration, error) {
	cdBytes, err := decodeB64URL(clientDataJSONB64)
	if err != nil {
		return VerifiedRegistration{}, fmt.Errorf("decode clientDataJSON: %w", err)
	}
	if err := verifyClientData(cdBytes, "webauthn.create", expectedChallenge, expectedOrigin); err != nil {
		return VerifiedRegistration{}, err
	}
	attBytes, err := decodeB64URL(attestationObjectB64)
	if err != nil {
		return VerifiedRegistration{}, fmt.Errorf("decode attestationObject: %w", err)
	}
	dec := &cborDecoder{data: attBytes}
	rootVal, err := dec.readValue(0)
	if err != nil {
		return VerifiedRegistration{}, fmt.Errorf("decode attestation CBOR: %w", err)
	}
	attMap, ok := rootVal.(map[any]any)
	if !ok {
		return VerifiedRegistration{}, errors.New("attestationObject must be a CBOR map")
	}
	authData, ok := attMap["authData"].([]byte)
	if !ok || len(authData) < 55 {
		return VerifiedRegistration{}, errors.New("invalid or truncated authenticatorData")
	}
	if err := verifyRPIDHash(authData[:32], rpID); err != nil {
		return VerifiedRegistration{}, err
	}
	flags := authData[32]
	if flags&flagUserPresent == 0 {
		return VerifiedRegistration{}, errors.New("authenticator user presence flag not set")
	}
	if flags&flagAttestedData == 0 {
		return VerifiedRegistration{}, errors.New("attested credential data flag not set")
	}
	signCount := binary.BigEndian.Uint32(authData[33:37])
	// Offset 37..53 is 16-byte AAGUID; 53..55 is credentialIdLength (uint16 big-endian).
	credIDLen := int(binary.BigEndian.Uint16(authData[53:55]))
	if credIDLen == 0 || credIDLen > 1024 || 55+credIDLen >= len(authData) {
		return VerifiedRegistration{}, errors.New("invalid credentialId length")
	}
	credID := authData[55 : 55+credIDLen]
	coseStart := 55 + credIDLen
	coseDec := &cborDecoder{data: authData[coseStart:]}
	coseVal, err := coseDec.readValue(0)
	if err != nil {
		return VerifiedRegistration{}, fmt.Errorf("decode COSE public key: %w", err)
	}
	coseBytes := authData[coseStart : coseStart+coseDec.pos]
	alg, _, err := parseCOSEPublicKey(coseVal)
	if err != nil {
		return VerifiedRegistration{}, err
	}
	return VerifiedRegistration{
		CredentialID:  base64.RawURLEncoding.EncodeToString(credID),
		PublicKeyCOSE: base64.RawURLEncoding.EncodeToString(coseBytes),
		Algorithm:     alg,
		SignCount:     signCount,
	}, nil
}

// VerifyAssertion validates a WebAuthn Level 2 get ceremony signature and sign-count anti-cloning check.
func VerifyAssertion(expectedChallenge, expectedOrigin, rpID, clientDataJSONB64, authenticatorDataB64, signatureB64, publicKeyCOSEB64 string, storedSignCount uint32) (uint32, error) {
	cdBytes, err := decodeB64URL(clientDataJSONB64)
	if err != nil {
		return 0, fmt.Errorf("decode clientDataJSON: %w", err)
	}
	if err := verifyClientData(cdBytes, "webauthn.get", expectedChallenge, expectedOrigin); err != nil {
		return 0, err
	}
	authData, err := decodeB64URL(authenticatorDataB64)
	if err != nil || len(authData) < 37 {
		return 0, errors.New("invalid authenticatorData")
	}
	if err := verifyRPIDHash(authData[:32], rpID); err != nil {
		return 0, err
	}
	if authData[32]&flagUserPresent == 0 {
		return 0, errors.New("authenticator user presence flag not set")
	}
	sig, err := decodeB64URL(signatureB64)
	if err != nil || len(sig) == 0 {
		return 0, errors.New("invalid assertion signature")
	}
	coseBytes, err := decodeB64URL(publicKeyCOSEB64)
	if err != nil {
		return 0, fmt.Errorf("decode stored COSE key: %w", err)
	}
	dec := &cborDecoder{data: coseBytes}
	coseVal, err := dec.readValue(0)
	if err != nil {
		return 0, fmt.Errorf("parse stored COSE key: %w", err)
	}
	alg, pubKey, err := parseCOSEPublicKey(coseVal)
	if err != nil {
		return 0, err
	}

	cdHash := sha256.Sum256(cdBytes)
	signedPayload := make([]byte, 0, len(authData)+len(cdHash))
	signedPayload = append(signedPayload, authData...)
	signedPayload = append(signedPayload, cdHash[:]...)

	switch alg {
	case AlgES256:
		ecPub, ok := pubKey.(*ecdsa.PublicKey)
		if !ok {
			return 0, errors.New("invalid ECDSA public key")
		}
		digest := sha256.Sum256(signedPayload)
		if !ecdsa.VerifyASN1(ecPub, digest[:], sig) {
			return 0, errors.New("ECDSA assertion signature verification failed")
		}
	case AlgEdDSA:
		edPub, ok := pubKey.(ed25519.PublicKey)
		if !ok {
			return 0, errors.New("invalid Ed25519 public key")
		}
		if !ed25519.Verify(edPub, signedPayload, sig) {
			return 0, errors.New("Ed25519 assertion signature verification failed")
		}
	case AlgRS256:
		rsaPub, ok := pubKey.(*rsa.PublicKey)
		if !ok {
			return 0, errors.New("invalid RSA public key")
		}
		digest := sha256.Sum256(signedPayload)
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], sig); err != nil {
			return 0, errors.New("RSA assertion signature verification failed")
		}
	default:
		return 0, fmt.Errorf("unsupported COSE algorithm %d", alg)
	}

	newCount := binary.BigEndian.Uint32(authData[33:37])
	// Per WebAuthn §7.2 step 21: if either counter is non-zero, signCount must strictly increase.
	if (storedSignCount > 0 || newCount > 0) && newCount <= storedSignCount {
		return 0, errors.New("authenticator signCount did not advance (possible cloned key)")
	}
	return newCount, nil
}

func verifyClientData(raw []byte, wantType, wantChallenge, wantOrigin string) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fmt.Errorf("parse clientDataJSON: %w", err)
	}
	if cd.Type != wantType {
		return fmt.Errorf("unexpected clientData type %q", cd.Type)
	}
	if subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(wantChallenge)) != 1 {
		return errors.New("WebAuthn challenge mismatch")
	}
	if cd.Origin != wantOrigin {
		return fmt.Errorf("WebAuthn origin mismatch: got %q want %q", cd.Origin, wantOrigin)
	}
	return nil
}

func verifyRPIDHash(got []byte, rpID string) error {
	want := sha256.Sum256([]byte(rpID))
	if subtle.ConstantTimeCompare(got, want[:]) != 1 {
		return errors.New("WebAuthn rpIdHash mismatch")
	}
	return nil
}

func parseCOSEPublicKey(v any) (int, any, error) {
	m, ok := v.(map[any]any)
	if !ok {
		return 0, nil, errors.New("COSE key must be a CBOR map")
	}
	kty, ok1 := asInt64(m[int64(1)])
	alg, ok2 := asInt64(m[int64(3)])
	if !ok1 || !ok2 {
		return 0, nil, errors.New("COSE key missing kty/alg")
	}
	switch {
	case kty == 2 && alg == AlgES256: // EC2 P-256
		crv, ok := asInt64(m[int64(-1)])
		xBytes, okX := m[int64(-2)].([]byte)
		yBytes, okY := m[int64(-3)].([]byte)
		if !ok || crv != 1 || !okX || !okY || len(xBytes) != 32 || len(yBytes) != 32 {
			return 0, nil, errors.New("invalid COSE ES256 P-256 key")
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		if !elliptic.P256().IsOnCurve(x, y) {
			return 0, nil, errors.New("COSE ES256 key point not on P-256")
		}
		return AlgES256, &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
	case kty == 1 && alg == AlgEdDSA: // OKP Ed25519
		crv, ok := asInt64(m[int64(-1)])
		xBytes, okX := m[int64(-2)].([]byte)
		if !ok || crv != 6 || !okX || len(xBytes) != ed25519.PublicKeySize {
			return 0, nil, errors.New("invalid COSE Ed25519 key")
		}
		return AlgEdDSA, ed25519.PublicKey(xBytes), nil
	case kty == 3 && alg == AlgRS256: // RSA
		nBytes, okN := m[int64(-1)].([]byte)
		eBytes, okE := m[int64(-2)].([]byte)
		if !okN || !okE || len(nBytes) < 256 || len(eBytes) == 0 || len(eBytes) > 8 {
			return 0, nil, errors.New("invalid COSE RS256 key")
		}
		e := int(new(big.Int).SetBytes(eBytes).Int64())
		if e < 3 {
			return 0, nil, errors.New("invalid RSA exponent")
		}
		return AlgRS256, &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: e}, nil
	default:
		return 0, nil, fmt.Errorf("unsupported COSE key kty=%d alg=%d", kty, alg)
	}
}

func asInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case uint64:
		return int64(x), true
	default:
		return 0, false
	}
}

func decodeB64URL(raw string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(raw); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(raw)
}

// --- Minimal Bounded RFC 8949 CBOR Decoder ---

type cborDecoder struct {
	data []byte
	pos  int
}

func (d *cborDecoder) readValue(depth int) (any, error) {
	if depth > 16 {
		return nil, errors.New("CBOR nesting depth exceeded")
	}
	if d.pos >= len(d.data) {
		return nil, errors.New("unexpected end of CBOR")
	}
	ib := d.data[d.pos]
	d.pos++
	major := ib >> 5
	ai := ib & 0x1f

	switch major {
	case 0: // unsigned integer
		u, err := d.readUint(ai)
		if err != nil {
			return nil, err
		}
		return int64(u), nil
	case 1: // negative integer (-1 - u)
		u, err := d.readUint(ai)
		if err != nil {
			return nil, err
		}
		return -1 - int64(u), nil
	case 2: // byte string
		n, err := d.readLen(ai)
		if err != nil {
			return nil, err
		}
		out := make([]byte, n)
		copy(out, d.data[d.pos:d.pos+n])
		d.pos += n
		return out, nil
	case 3: // text string
		n, err := d.readLen(ai)
		if err != nil {
			return nil, err
		}
		s := string(d.data[d.pos : d.pos+n])
		d.pos += n
		return s, nil
	case 4: // array
		n, err := d.readCount(ai)
		if err != nil {
			return nil, err
		}
		arr := make([]any, n)
		for i := range n {
			v, err := d.readValue(depth + 1)
			if err != nil {
				return nil, err
			}
			arr[i] = v
		}
		return arr, nil
	case 5: // map
		n, err := d.readCount(ai)
		if err != nil {
			return nil, err
		}
		m := make(map[any]any, n)
		for range n {
			k, err := d.readValue(depth + 1)
			if err != nil {
				return nil, err
			}
			v, err := d.readValue(depth + 1)
			if err != nil {
				return nil, err
			}
			m[k] = v
		}
		return m, nil
	case 6: // semantic tag -> unwrap inner value
		if _, err := d.readUint(ai); err != nil {
			return nil, err
		}
		return d.readValue(depth + 1)
	case 7: // simple/bool/null
		switch ai {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22, 23:
			return nil, nil
		default:
			if _, err := d.readUint(ai); err != nil {
				return nil, err
			}
			return nil, nil
		}
	default:
		return nil, fmt.Errorf("unsupported CBOR major type %d", major)
	}
}

func (d *cborDecoder) readUint(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		if d.pos+1 > len(d.data) {
			return 0, errors.New("truncated CBOR uint8")
		}
		v := uint64(d.data[d.pos])
		d.pos++
		return v, nil
	case ai == 25:
		if d.pos+2 > len(d.data) {
			return 0, errors.New("truncated CBOR uint16")
		}
		v := uint64(binary.BigEndian.Uint16(d.data[d.pos : d.pos+2]))
		d.pos += 2
		return v, nil
	case ai == 26:
		if d.pos+4 > len(d.data) {
			return 0, errors.New("truncated CBOR uint32")
		}
		v := uint64(binary.BigEndian.Uint32(d.data[d.pos : d.pos+4]))
		d.pos += 4
		return v, nil
	case ai == 27:
		if d.pos+8 > len(d.data) {
			return 0, errors.New("truncated CBOR uint64")
		}
		v := binary.BigEndian.Uint64(d.data[d.pos : d.pos+8])
		d.pos += 8
		return v, nil
	default:
		return 0, fmt.Errorf("unsupported CBOR additional info %d", ai)
	}
}

func (d *cborDecoder) readLen(ai byte) (int, error) {
	u, err := d.readUint(ai)
	if err != nil {
		return 0, err
	}
	if u > uint64(len(d.data)-d.pos) || u > 1<<20 {
		return 0, errors.New("CBOR byte/text length out of bounds")
	}
	return int(u), nil
}

func (d *cborDecoder) readCount(ai byte) (int, error) {
	u, err := d.readUint(ai)
	if err != nil {
		return 0, err
	}
	if u > 4096 {
		return 0, errors.New("CBOR container count exceeds limit")
	}
	return int(u), nil
}
