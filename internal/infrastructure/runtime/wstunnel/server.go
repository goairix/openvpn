package wstunnel

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

const (
	defaultMaxConcurrent = 1024
	tunnelIdleTimeout    = 3 * time.Minute
)

// Server listens on HTTPS/TLS and bridges authenticated WireGuard UDP packets over WebSocket binary frames.
type Server struct {
	mu            sync.Mutex
	certDir       string
	bindAddr      string
	activePort    uint16
	activePath    string
	targetUDPAddr string
	httpSrv       *http.Server
	listener      net.Listener
	activeTunnels atomic.Int32
	maxConcurrent int32
}

// NewServer constructs a WSTunnel server storing its auto-generated TLS identity in certDir.
func NewServer(certDir string) *Server {
	return &Server{
		certDir:       certDir,
		bindAddr:      "0.0.0.0",
		maxConcurrent: defaultMaxConcurrent,
	}
}

// Addr returns the live bound listen address (useful in tests with ephemeral port 0).
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// ApplySnapshot reconciles the WSTunnel TLS listener against the active policy snapshot.
func (s *Server) ApplySnapshot(_ context.Context, snap domain.Snapshot) error {
	if snap.WireGuard == nil || !snap.WireGuard.Config.Enabled || !snap.WireGuard.Config.WSTunnelEnabled {
		return s.Close()
	}
	cfg := snap.WireGuard.Config
	port := cfg.WSTunnelPort
	if port == 0 {
		port = 443
	}
	path := strings.TrimSpace(cfg.WSTunnelPath)
	if path == "" {
		path = "/wg-tunnel"
	}
	target := fmt.Sprintf("127.0.0.1:%d", cfg.Port)
	return s.Start(port, path, target, cfg.PublicHost)
}

// Start starts or reconfigures the TLS 1.3 WebSocket listener on bindAddr:port bridging to targetUDPAddr.
func (s *Server) Start(port uint16, path, targetUDPAddr, publicHost string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil && s.activePort == port && s.activePath == path && s.targetUDPAddr == targetUDPAddr {
		return nil
	}
	if s.httpSrv != nil {
		_ = s.httpSrv.Close()
		s.httpSrv = nil
		s.listener = nil
	}
	cert, err := ensureSelfSignedCert(s.certDir, publicHost)
	if err != nil {
		return fmt.Errorf("wstunnel tls cert: %w", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	ln, err := tls.Listen("tcp", fmt.Sprintf("%s:%d", s.bindAddr, port), tlsCfg)
	if err != nil {
		return fmt.Errorf("wstunnel listen :%d: %w", port, err)
	}
	s.activePort = port
	s.activePath = path
	s.targetUDPAddr = targetUDPAddr
	s.listener = ln
	s.httpSrv = &http.Server{
		Handler:           http.HandlerFunc(s.handleHTTP),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func(srv *http.Server, l net.Listener) {
		if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			log.Printf("wstunnel serve: %v", err)
		}
	}(s.httpSrv, ln)
	return nil
}

// Close shuts down the active WSTunnel listener.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.httpSrv != nil {
		err := s.httpSrv.Close()
		s.httpSrv = nil
		s.listener = nil
		s.activePort = 0
		return err
	}
	return nil
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	wantPath := s.activePath
	targetAddr := s.targetUDPAddr
	s.mu.Unlock()

	// Return bland 404 Not Found to non-matching paths or non-WebSocket probes to resist active probing.
	if r.Method != http.MethodGet || r.URL.Path != wantPath {
		http.NotFound(w, r)
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		!strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") ||
		r.Header.Get("Sec-WebSocket-Version") != "13" {
		http.NotFound(w, r)
		return
	}
	clientKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if clientKey == "" {
		http.NotFound(w, r)
		return
	}
	if s.activeTunnels.Add(1) > s.maxConcurrent {
		s.activeTunnels.Add(-1)
		http.Error(w, "service busy", http.StatusServiceUnavailable)
		return
	}
	defer s.activeTunnels.Add(-1)

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	accept := ComputeAcceptKey(clientKey)
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
	}

	udpConn, err := net.DialTimeout("udp", targetAddr, 2*time.Second)
	if err != nil {
		_ = WriteFrame(conn, opClose, nil, false)
		return
	}
	defer udpConn.Close()

	var writeMu sync.Mutex
	writeWS := func(op byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return WriteFrame(conn, op, payload, false)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, MaxPayloadBytes)
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(tunnelIdleTimeout))
			n, err := udpConn.Read(buf)
			if err != nil {
				return
			}
			if err := writeWS(opBinary, buf[:n]); err != nil {
				return
			}
		}
	}()

	for {
		_ = conn.SetReadDeadline(time.Now().Add(tunnelIdleTimeout))
		op, payload, err := ReadFrame(rw.Reader, true)
		if err != nil {
			break
		}
		switch op {
		case opBinary:
			if len(payload) > 0 {
				_ = udpConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, err := udpConn.Write(payload); err != nil {
					_ = udpConn.Close()
					<-done
					return
				}
			}
		case opPing:
			if err := writeWS(opPong, payload); err != nil {
				_ = udpConn.Close()
				<-done
				return
			}
		case opClose:
			_ = writeWS(opClose, nil)
			_ = udpConn.Close()
			<-done
			return
		}
	}
	_ = udpConn.Close()
	<-done
}

func ensureSelfSignedCert(dir, host string) (tls.Certificate, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return tls.Certificate{}, err
	}
	certPath := filepath.Join(dir, "wstunnel.crt")
	keyPath := filepath.Join(dir, "wstunnel.key")
	if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		return cert, nil
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "openvpn-wstunnel"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	} else if host != "" {
		tmpl.DNSNames = append(tmpl.DNSNames, host)
	}
	tmpl.IPAddresses = append(tmpl.IPAddresses, net.IPv4(127, 0, 0, 1))
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

var _ *bufio.Reader
