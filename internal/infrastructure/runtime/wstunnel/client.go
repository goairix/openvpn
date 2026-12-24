package wstunnel

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Client dials a gateway WSTunnel WebSocket endpoint and proxies a local UDP socket over TLS.
type Client struct {
	RemoteURL string
	TLSConfig *tls.Config
}

// Dial performs an RFC 6455 WebSocket handshake over TLS and returns the raw stream + buffered reader.
func (c *Client) Dial(ctx context.Context) (net.Conn, *bufio.Reader, error) {
	u, err := url.Parse(c.RemoteURL)
	if err != nil || (u.Scheme != "wss" && u.Scheme != "https") || u.Host == "" {
		return nil, nil, fmt.Errorf("invalid wss URL %q", c.RemoteURL)
	}
	host := u.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, "443")
	}
	path := u.RequestURI()
	if path == "" {
		path = "/wg-tunnel"
	}
	tlsCfg := c.TLSConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tlsCfg = tlsCfg.Clone()
	}
	if tlsCfg.ServerName == "" {
		h, _, _ := net.SplitHostPort(host)
		tlsCfg.ServerName = h
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config:    tlsCfg,
	}
	conn, err := dialer.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, nil, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	reqText := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, u.Host, key)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(reqText)); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	br := bufio.NewReaderSize(conn, 65536+64)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("wstunnel upgrade rejected: HTTP %d", resp.StatusCode)
	}
	if strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")) != ComputeAcceptKey(key) {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("wstunnel invalid Sec-WebSocket-Accept")
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, br, nil
}

// ProxyUDP binds a local UDP socket at listenAddr and relays datagrams over the WSS tunnel until ctx is cancelled.
// It automatically reconnects with bounded backoff when the underlying TLS stream drops.
func (c *Client) ProxyUDP(ctx context.Context, listenAddr string, onReady func(actualAddr string)) error {
	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return err
	}
	defer udpConn.Close()
	if onReady != nil {
		onReady(udpConn.LocalAddr().String())
	}

	var peerMu sync.RWMutex
	var lastPeer *net.UDPAddr
	inboundCh := make(chan []byte, 256)

	go func() {
		<-ctx.Done()
		_ = udpConn.Close()
	}()

	go func() {
		buf := make([]byte, MaxPayloadBytes)
		for {
			n, addr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			peerMu.Lock()
			lastPeer = addr
			peerMu.Unlock()
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			select {
			case inboundCh <- pkt:
			default:
				// Drop oldest burst packet under backpressure; WireGuard handles UDP loss natively.
			}
		}
	}()

	backoff := 500 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return nil
		}
		wsConn, br, err := c.Dial(ctx)
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(backoff):
				backoff = min(backoff*2, 10*time.Second)
				continue
			}
		}
		backoff = 500 * time.Millisecond
		err = runSession(ctx, wsConn, br, inboundCh, func(payload []byte) {
			peerMu.RLock()
			target := lastPeer
			peerMu.RUnlock()
			if target != nil {
				_, _ = udpConn.WriteToUDP(payload, target)
			}
		})
		_ = wsConn.Close()
		if ctx.Err() != nil {
			return nil
		}
		_ = err
	}
}

func runSession(ctx context.Context, conn net.Conn, br *bufio.Reader, outbound <-chan []byte, onDownlink func([]byte)) error {
	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var writeMu sync.Mutex
	writeMasked := func(op byte, data []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return WriteFrame(conn, op, data, true)
	}

	errCh := make(chan error, 2)
	go func() {
		<-sessCtx.Done()
		_ = conn.Close()
	}()

	// Uplink UDP -> WebSocket + periodic keepalive ping.
	go func() {
		ping := time.NewTicker(30 * time.Second)
		defer ping.Stop()
		for {
			select {
			case <-sessCtx.Done():
				errCh <- nil
				return
			case pkt := <-outbound:
				if err := writeMasked(opBinary, pkt); err != nil {
					cancel()
					errCh <- err
					return
				}
			case <-ping.C:
				if err := writeMasked(opPing, nil); err != nil {
					cancel()
					errCh <- err
					return
				}
			}
		}
	}()

	// Downlink WebSocket -> UDP.
	go func() {
		for {
			op, payload, err := ReadFrame(br, false)
			if err != nil {
				cancel()
				errCh <- err
				return
			}
			switch op {
			case opBinary:
				if len(payload) > 0 {
					onDownlink(payload)
				}
			case opPing:
				_ = writeMasked(opPong, payload)
			case opClose:
				cancel()
				errCh <- ErrClosed
				return
			}
		}
	}()

	err1 := <-errCh
	<-errCh
	return err1
}
