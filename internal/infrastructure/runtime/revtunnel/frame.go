// Package revtunnel implements a pure-Go outbound WebSocket binary stream multiplexer
// for zero-public-IP edge connectors (L7 HTTP/S and L4 TCP/UDP reverse tunneling).
package revtunnel

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/infrastructure/runtime/wstunnel"
)

const (
	// frameHeaderSize is type(1) + flags(1) + streamID(4) + length(4).
	frameHeaderSize = 10

	// MaxChunkBytes caps each TCP stream chunk inside a WebSocket frame to avoid head-of-line starvation.
	MaxChunkBytes = 32768
	// MaxUDPDatagramBytes caps each tunneled UDP datagram inside a single frame (<= wstunnel.MaxPayloadBytes - frameHeaderSize).
	MaxUDPDatagramBytes = 65507

	wsOpcodeBinary byte = 0x2
	wsOpcodeClose  byte = 0x8
	wsOpcodePing   byte = 0x9
	wsOpcodePong   byte = 0xA

	FrameStreamOpen    byte = 1
	FrameStreamOpenAck byte = 2
	FrameStreamData    byte = 3
	FrameStreamClose   byte = 4
	FramePing          byte = 5
	FramePong          byte = 6
	FrameConfigSync    byte = 7

	FlagEOF byte = 1 << 0
	FlagRST byte = 1 << 1
)

// Frame is one multiplexed control or stream message carried inside a WebSocket binary frame.
type Frame struct {
	Type     byte
	Flags    byte
	StreamID uint32
	Payload  []byte
}

// TargetSpec describes one control-plane authorized target that an edge connector may dial locally.
type TargetSpec struct {
	ServiceID  string `json:"service_id"`
	Protocol   string `json:"protocol"` // "http", "https", "tcp", "udp"
	TargetAddr string `json:"target_addr"`
}

type streamOpenPayload struct {
	ServiceID string `json:"service_id"`
	Protocol  string `json:"protocol"`
}

type streamOpenAckPayload struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func encodeFrame(f Frame) ([]byte, error) {
	if len(f.Payload) > wstunnel.MaxPayloadBytes-frameHeaderSize {
		return nil, fmt.Errorf("revtunnel: frame payload %d exceeds limit", len(f.Payload))
	}
	buf := make([]byte, frameHeaderSize+len(f.Payload))
	buf[0] = f.Type
	buf[1] = f.Flags
	binary.BigEndian.PutUint32(buf[2:6], f.StreamID)
	binary.BigEndian.PutUint32(buf[6:10], uint32(len(f.Payload)))
	copy(buf[frameHeaderSize:], f.Payload)
	return buf, nil
}

func decodeFrame(raw []byte) (Frame, error) {
	if len(raw) < frameHeaderSize {
		return Frame{}, fmt.Errorf("revtunnel: truncated frame (%d bytes)", len(raw))
	}
	length := int(binary.BigEndian.Uint32(raw[6:10]))
	if length < 0 || frameHeaderSize+length != len(raw) {
		return Frame{}, fmt.Errorf("revtunnel: frame length mismatch (hdr=%d actual=%d)", length, len(raw)-frameHeaderSize)
	}
	payload := make([]byte, length)
	copy(payload, raw[frameHeaderSize:])
	return Frame{
		Type:     raw[0],
		Flags:    raw[1],
		StreamID: binary.BigEndian.Uint32(raw[2:6]),
		Payload:  payload,
	}, nil
}

// UpgradeServer performs an RFC 6455 WebSocket upgrade on an HTTP handler and returns the hijacked connection.
func UpgradeServer(w http.ResponseWriter, r *http.Request) (net.Conn, *bufio.Reader, error) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, nil, errors.New("revtunnel: upgrade requires GET")
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		!strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") ||
		r.Header.Get("Sec-WebSocket-Version") != "13" {
		http.Error(w, "bad websocket upgrade request", http.StatusBadRequest)
		return nil, nil, errors.New("revtunnel: invalid websocket upgrade headers")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, nil, errors.New("revtunnel: missing Sec-WebSocket-Key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket hijack unsupported", http.StatusInternalServerError)
		return nil, nil, errors.New("revtunnel: http.ResponseWriter does not support hijack")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, nil, err
	}
	accept := wstunnel.ComputeAcceptKey(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := io.WriteString(conn, resp); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, rw.Reader, nil
}

// DialWebSocket opens an outbound RFC 6455 WebSocket connection (ws:// or wss://) with custom headers.
func DialWebSocket(ctx context.Context, rawURL string, headers http.Header, tlsCfg *tls.Config) (net.Conn, *bufio.Reader, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, nil, fmt.Errorf("revtunnel: parse ws url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	var useTLS bool
	switch scheme {
	case "wss", "https":
		useTLS = true
	case "ws", "http":
		useTLS = false
	default:
		return nil, nil, fmt.Errorf("revtunnel: unsupported scheme %q", u.Scheme)
	}
	host := u.Host
	if _, _, splitErr := net.SplitHostPort(host); splitErr != nil {
		if useTLS {
			host = net.JoinHostPort(host, "443")
		} else {
			host = net.JoinHostPort(host, "80")
		}
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	var conn net.Conn
	if useTLS {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname()}
		if tlsCfg != nil {
			cfg = tlsCfg.Clone()
			if cfg.ServerName == "" {
				cfg.ServerName = u.Hostname()
			}
		}
		td := &tls.Dialer{NetDialer: dialer, Config: cfg}
		conn, err = td.DialContext(ctx, "tcp", host)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, nil, err
	}

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	clientKey := base64.StdEncoding.EncodeToString(nonce[:])
	reqPath := u.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	if hasHeaderCRLF(reqPath) || hasHeaderCRLF(u.Host) {
		_ = conn.Close()
		return nil, nil, errors.New("revtunnel: invalid characters in request URL")
	}

	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", reqPath)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", clientKey)
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	for k, vals := range headers {
		if hasHeaderCRLF(k) {
			_ = conn.Close()
			return nil, nil, fmt.Errorf("revtunnel: invalid header name %q", k)
		}
		for _, v := range vals {
			if hasHeaderCRLF(v) {
				_ = conn.Close()
				return nil, nil, fmt.Errorf("revtunnel: invalid header value for %q", k)
			}
			fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
		}
	}
	reqBuf.WriteString("\r\n")

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	}
	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	br := bufio.NewReaderSize(conn, 64*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("revtunnel: read websocket upgrade response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("revtunnel: websocket upgrade rejected with HTTP %d", resp.StatusCode)
	}
	wantAccept := wstunnel.ComputeAcceptKey(clientKey)
	if strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")) != wantAccept {
		_ = conn.Close()
		return nil, nil, errors.New("revtunnel: invalid Sec-WebSocket-Accept header")
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, br, nil
}

func hasHeaderCRLF(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}
