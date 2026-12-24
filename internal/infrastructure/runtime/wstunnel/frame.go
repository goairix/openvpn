// Package wstunnel implements a pure-Go RFC 6455 WebSocket-over-TLS UDP-over-Stream tunnel
// so WireGuard clients can traverse restrictive firewalls that block UDP or inspect WireGuard headers.
package wstunnel

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	// MaxPayloadBytes bounds each encapsulated UDP datagram to the maximum IPv4/UDP payload size.
	MaxPayloadBytes = 65535

	opBinary byte = 0x2
	opClose  byte = 0x8
	opPing   byte = 0x9
	opPong   byte = 0xA
)

var (
	ErrFrameTooLarge = errors.New("wstunnel: frame exceeds maximum UDP datagram size")
	ErrUnmaskedFrame = errors.New("wstunnel: client-to-server frame must be masked")
	ErrClosed        = errors.New("wstunnel: peer closed connection")
)

// ComputeAcceptKey computes the RFC 6455 Sec-WebSocket-Accept header value.
func ComputeAcceptKey(clientKey string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, clientKey)
	_, _ = io.WriteString(h, wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// ReadFrame reads a single WebSocket frame, enforcing payload limits and RFC 6455 masking rules.
func ReadFrame(r *bufio.Reader, requireMask bool) (opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	opcode = hdr[0] & 0x0F
	masked := hdr[1]&0x80 != 0
	if requireMask && !masked {
		return 0, nil, ErrUnmaskedFrame
	}
	length := uint64(hdr[1] & 0x7F)
	switch length {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	if length > MaxPayloadBytes {
		return 0, nil, ErrFrameTooLarge
	}
	var maskKey [4]byte
	if masked {
		if _, err = io.ReadFull(r, maskKey[:]); err != nil {
			return 0, nil, err
		}
	}
	payload = make([]byte, length)
	if length > 0 {
		if _, err = io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i&3]
			}
		}
	}
	return opcode, payload, nil
}

// WriteFrame writes a single FIN=1 WebSocket frame, optionally applying client-side RFC 6455 masking.
func WriteFrame(w io.Writer, opcode byte, payload []byte, mask bool) error {
	if len(payload) > MaxPayloadBytes {
		return ErrFrameTooLarge
	}
	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0F)
	n := 2
	switch {
	case len(payload) <= 125:
		hdr[1] = byte(len(payload))
	default:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(payload)))
		n = 4
	}
	var maskKey [4]byte
	if mask {
		hdr[1] |= 0x80
		if _, err := rand.Read(maskKey[:]); err != nil {
			return fmt.Errorf("wstunnel mask entropy: %w", err)
		}
		copy(hdr[n:n+4], maskKey[:])
		n += 4
	}
	frame := make([]byte, n+len(payload))
	copy(frame[:n], hdr[:n])
	copy(frame[n:], payload)
	if mask {
		for i := 0; i < len(payload); i++ {
			frame[n+i] ^= maskKey[i&3]
		}
	}
	_, err := w.Write(frame)
	return err
}
