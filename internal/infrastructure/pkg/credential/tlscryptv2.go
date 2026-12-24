package credential

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
)

const (
	// TLSCryptV2ServerKeySize is the 128-byte raw size of an OpenVPN tls-crypt-v2 server key
	// (64-byte cipher key slot + 64-byte HMAC key slot; AES-256-CTR and HMAC-SHA-256 each use the first 32 bytes).
	TLSCryptV2ServerKeySize = 128
	// TLSCryptV2ClientKeySize is the 256-byte raw size of an OpenVPN tls-crypt-v2 per-client key.
	TLSCryptV2ClientKeySize = 256
	// TLSCryptV2TagSize is the 32-byte HMAC-SHA-256 authentication tag / SIV prefix length.
	TLSCryptV2TagSize = 32
	// TLSCryptV2MaxMetadataLen is the OpenVPN maximum metadata payload length (including the 1-byte type tag).
	TLSCryptV2MaxMetadataLen = 735

	tlsCryptV2MetadataTypeUser byte = 0x00

	tlsCryptV2ServerKeyPEMType = "OpenVPN tls-crypt-v2 server key"
	tlsCryptV2ClientKeyPEMType = "OpenVPN tls-crypt-v2 client key"
)

// GenerateTLSCryptV2ServerKey creates a cryptographically random 128-byte OpenVPN tls-crypt-v2 server key.
func GenerateTLSCryptV2ServerKey() ([]byte, error) {
	key := make([]byte, TLSCryptV2ServerKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate tls-crypt-v2 server key: %w", err)
	}
	return key, nil
}

// EncodeTLSCryptV2ServerKeyPEM serializes a 128-byte server key into the OpenVPN PEM format.
func EncodeTLSCryptV2ServerKeyPEM(serverKey []byte) ([]byte, error) {
	if len(serverKey) != TLSCryptV2ServerKeySize {
		return nil, fmt.Errorf("invalid tls-crypt-v2 server key length: %d", len(serverKey))
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  tlsCryptV2ServerKeyPEMType,
		Bytes: serverKey,
	}), nil
}

// WrapTLSCryptV2ClientKey generates a fresh 256-byte per-client key and wraps it with the server key
// using OpenVPN 2.6's tls-crypt-v2 SIV construction:
//
//	WKc = T || AES-256-CTR(Ke, IV=T[0:16], Kc || metadata) || net_len
//	T   = HMAC-SHA-256(Ka, net_len || Kc || metadata)
//
// where net_len = uint16_be(len(WKc)) and client PEM payload = Kc || WKc.
func WrapTLSCryptV2ClientKey(serverKey, userMetadata []byte) ([]byte, error) {
	if len(serverKey) != TLSCryptV2ServerKeySize {
		return nil, fmt.Errorf("invalid tls-crypt-v2 server key length: %d", len(serverKey))
	}
	if 1+len(userMetadata) > TLSCryptV2MaxMetadataLen {
		return nil, fmt.Errorf("tls-crypt-v2 metadata too long: %d bytes", len(userMetadata))
	}
	clientKey := make([]byte, TLSCryptV2ClientKeySize)
	if _, err := rand.Read(clientKey); err != nil {
		return nil, fmt.Errorf("generate tls-crypt-v2 client key: %w", err)
	}

	metadata := make([]byte, 1+len(userMetadata))
	metadata[0] = tlsCryptV2MetadataTypeUser
	copy(metadata[1:], userMetadata)

	plaintext := make([]byte, 0, len(clientKey)+len(metadata))
	plaintext = append(plaintext, clientKey...)
	plaintext = append(plaintext, metadata...)

	wkcLen := TLSCryptV2TagSize + len(plaintext) + 2
	var netLen [2]byte
	binary.BigEndian.PutUint16(netLen[:], uint16(wkcLen))

	// OpenVPN uses serverKey[0:32] for AES-256-CTR encryption and serverKey[64:96] for HMAC-SHA-256.
	ke := serverKey[0:32]
	ka := serverKey[64:96]

	mac := hmac.New(sha256.New, ka)
	mac.Write(netLen[:])
	mac.Write(plaintext)
	tag := mac.Sum(nil)

	block, err := aes.NewCipher(ke)
	if err != nil {
		return nil, fmt.Errorf("init tls-crypt-v2 AES cipher: %w", err)
	}
	ciphertext := make([]byte, len(plaintext))
	cipher.NewCTR(block, tag[:aes.BlockSize]).XORKeyStream(ciphertext, plaintext)

	raw := make([]byte, 0, TLSCryptV2ClientKeySize+wkcLen)
	raw = append(raw, clientKey...)
	raw = append(raw, tag...)
	raw = append(raw, ciphertext...)
	raw = append(raw, netLen[:]...)

	return pem.EncodeToMemory(&pem.Block{
		Type:  tlsCryptV2ClientKeyPEMType,
		Bytes: raw,
	}), nil
}

// UnwrapTLSCryptV2ClientKey validates and unwraps a client key PEM against serverKey.
// It returns the recovered 256-byte client key and raw metadata payload (excluding the 1-byte type tag).
func UnwrapTLSCryptV2ClientKey(serverKey, clientPEM []byte) ([]byte, []byte, error) {
	if len(serverKey) != TLSCryptV2ServerKeySize {
		return nil, nil, fmt.Errorf("invalid tls-crypt-v2 server key length: %d", len(serverKey))
	}
	blk, _ := pem.Decode(clientPEM)
	if blk == nil || blk.Type != tlsCryptV2ClientKeyPEMType {
		return nil, nil, errors.New("invalid tls-crypt-v2 client key PEM")
	}
	raw := blk.Bytes
	minLen := TLSCryptV2ClientKeySize + TLSCryptV2TagSize + TLSCryptV2ClientKeySize + 1 + 2
	if len(raw) < minLen {
		return nil, nil, fmt.Errorf("truncated tls-crypt-v2 client key: %d bytes", len(raw))
	}

	plainKc := raw[:TLSCryptV2ClientKeySize]
	wkc := raw[TLSCryptV2ClientKeySize:]
	declaredLen := int(binary.BigEndian.Uint16(wkc[len(wkc)-2:]))
	if declaredLen != len(wkc) {
		return nil, nil, fmt.Errorf("tls-crypt-v2 WKc length mismatch: declared=%d actual=%d", declaredLen, len(wkc))
	}

	tag := wkc[:TLSCryptV2TagSize]
	ciphertext := wkc[TLSCryptV2TagSize : len(wkc)-2]
	netLen := wkc[len(wkc)-2:]

	ke := serverKey[0:32]
	ka := serverKey[64:96]

	block, err := aes.NewCipher(ke)
	if err != nil {
		return nil, nil, err
	}
	plaintext := make([]byte, len(ciphertext))
	cipher.NewCTR(block, tag[:aes.BlockSize]).XORKeyStream(plaintext, ciphertext)

	mac := hmac.New(sha256.New, ka)
	mac.Write(netLen)
	mac.Write(plaintext)
	expectedTag := mac.Sum(nil)
	if subtle.ConstantTimeCompare(tag, expectedTag) != 1 {
		return nil, nil, errors.New("tls-crypt-v2 authentication tag verification failed")
	}

	unwrappedKc := plaintext[:TLSCryptV2ClientKeySize]
	if subtle.ConstantTimeCompare(plainKc, unwrappedKc) != 1 {
		return nil, nil, errors.New("tls-crypt-v2 plaintext and wrapped client keys diverge")
	}
	meta := plaintext[TLSCryptV2ClientKeySize:]
	if len(meta) == 0 {
		return nil, nil, errors.New("missing tls-crypt-v2 metadata type byte")
	}
	if meta[0] != tlsCryptV2MetadataTypeUser {
		return nil, nil, fmt.Errorf("unexpected tls-crypt-v2 metadata type 0x%02x", meta[0])
	}
	return unwrappedKc, meta[1:], nil
}
