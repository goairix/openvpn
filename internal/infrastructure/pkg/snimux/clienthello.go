// Package snimux implements a pure-Go zero-decryption TLS SNI/ALPN multiplexer
// that shares a single TCP 443 listener across local HTTPS/ZTNA, tunneling endpoints,
// and L4 TLS passthrough backends.
package snimux

import (
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"time"
)

const (
	// DefaultMaxHelloBytes caps the TLS ClientHello read buffer to prevent memory amplification.
	DefaultMaxHelloBytes = 16384
	// DefaultHandshakeTimeout bounds how long a newly accepted connection may stall before sending ClientHello.
	DefaultHandshakeTimeout = 3 * time.Second
	// DefaultDialTimeout bounds backend TCP dial latency for passthrough routes.
	DefaultDialTimeout = 10 * time.Second

	tlsRecordTypeHandshake  = 0x16
	tlsHandshakeClientHello = 0x01
	tlsExtServerName        = 0x0000
	tlsExtALPN              = 0x0010
	tlsSNIHostName          = 0x00
)

// ErrHelloTooLarge indicates a ClientHello record exceeded the configured MaxHelloBytes cap.
var ErrHelloTooLarge = errors.New("snimux: TLS ClientHello exceeds max allowed size")

// ClientHelloInfo holds the metadata inspected from an incoming TLS ClientHello without decrypting it.
type ClientHelloInfo struct {
	ServerName string
	ALPN       []string
	IsTLS      bool
}

// ParseClientHello peeks a TLS ClientHello record from r without consuming beyond the record,
// returning extracted SNI/ALPN metadata alongside the exact raw bytes read so they can be replayed.
func ParseClientHello(r io.Reader, maxBytes int) (ClientHelloInfo, []byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxHelloBytes
	}
	if maxBytes < 5 {
		maxBytes = 5
	}

	// Read up to the 5-byte TLS record header; bail out immediately on the first read if non-TLS.
	hdr := make([]byte, 5)
	hdrRead := 0
	for hdrRead < 5 {
		n, err := r.Read(hdr[hdrRead:])
		if n > 0 {
			hdrRead += n
			if hdr[0] != tlsRecordTypeHandshake {
				return ClientHelloInfo{IsTLS: false}, append([]byte(nil), hdr[:hdrRead]...), nil
			}
			if hdrRead >= 2 && hdr[1] != 0x03 {
				return ClientHelloInfo{IsTLS: false}, append([]byte(nil), hdr[:hdrRead]...), nil
			}
		}
		if err != nil {
			if hdrRead > 0 && errors.Is(err, io.EOF) {
				return ClientHelloInfo{IsTLS: false}, append([]byte(nil), hdr[:hdrRead]...), nil
			}
			return ClientHelloInfo{}, append([]byte(nil), hdr[:hdrRead]...), err
		}
	}

	// Validate TLS record major version (0x03) and minor version (0x00..0x04).
	if hdr[1] != 0x03 || hdr[2] > 0x04 {
		return ClientHelloInfo{IsTLS: false}, append([]byte(nil), hdr...), nil
	}

	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 0 || 5+recLen > maxBytes {
		return ClientHelloInfo{IsTLS: true}, append([]byte(nil), hdr...), ErrHelloTooLarge
	}

	raw := make([]byte, 5+recLen)
	copy(raw[:5], hdr)
	if _, err := io.ReadFull(r, raw[5:]); err != nil {
		return ClientHelloInfo{IsTLS: true}, raw, err
	}

	info := parseClientHelloPayload(raw[5:])
	info.IsTLS = true
	return info, raw, nil
}

func parseClientHelloPayload(payload []byte) ClientHelloInfo {
	var info ClientHelloInfo
	// Handshake header: type(1) + length(3)
	if len(payload) < 4 || payload[0] != tlsHandshakeClientHello {
		return info
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	body := payload[4:]
	if hsLen < len(body) {
		body = body[:hsLen]
	}

	// ClientHello: legacy_version(2) + random(32)
	pos := 2 + 32
	if len(body) < pos+1 {
		return info
	}
	// Session ID
	sidLen := int(body[pos])
	pos += 1 + sidLen
	if len(body) < pos+2 {
		return info
	}
	// Cipher suites
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + csLen
	if len(body) < pos+1 {
		return info
	}
	// Compression methods
	cmLen := int(body[pos])
	pos += 1 + cmLen
	if len(body) < pos+2 {
		return info
	}
	// Extensions
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if len(body) < pos+extTotalLen {
		extTotalLen = len(body) - pos
	}
	exts := body[pos : pos+extTotalLen]

	for len(exts) >= 4 {
		extType := binary.BigEndian.Uint16(exts[0:2])
		extLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if extLen > len(exts) {
			break
		}
		extData := exts[:extLen]
		exts = exts[extLen:]

		switch extType {
		case tlsExtServerName:
			if sni := parseSNIExtension(extData); sni != "" {
				info.ServerName = sni
			}
		case tlsExtALPN:
			info.ALPN = parseALPNExtension(extData)
		}
	}
	return info
}

func parseSNIExtension(data []byte) string {
	if len(data) < 2 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	data = data[2:]
	if listLen < len(data) {
		data = data[:listLen]
	}
	for len(data) >= 3 {
		nameType := data[0]
		nameLen := int(binary.BigEndian.Uint16(data[1:3]))
		data = data[3:]
		if nameLen > len(data) {
			break
		}
		if nameType == tlsSNIHostName {
			return NormalizeSNI(string(data[:nameLen]))
		}
		data = data[nameLen:]
	}
	return ""
}

func parseALPNExtension(data []byte) []string {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	data = data[2:]
	if listLen < len(data) {
		data = data[:listLen]
	}
	var protos []string
	for len(data) >= 1 {
		pLen := int(data[0])
		data = data[1:]
		if pLen == 0 || pLen > len(data) {
			break
		}
		protos = append(protos, string(data[:pLen]))
		data = data[pLen:]
	}
	return protos
}

// NormalizeSNI canonicalizes an SNI hostname to lowercase without trailing dots.
func NormalizeSNI(raw string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
}
