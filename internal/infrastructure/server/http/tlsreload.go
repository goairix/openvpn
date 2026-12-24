// Package http provides TLS certificate reloading, listener validation, and graceful HTTP/Metrics servers.
package http

import (
	"crypto/tls"
	"log"
	"os"
	"sync"
	"time"
)

// CertReloader dynamically reloads TLS certificate and key files when they change
// on disk, allowing zero-downtime HTTPS certificate renewal.
type CertReloader struct {
	certPath      string
	keyPath       string
	checkInterval time.Duration

	mu        sync.RWMutex
	cert      *tls.Certificate
	certMod   time.Time
	certSize  int64
	keyMod    time.Time
	keySize   int64
	lastCheck time.Time
}

// NewCertReloader loads the initial certificate pair and returns a reloader for tls.Config.GetCertificate.
func NewCertReloader(certPath, keyPath string) (*CertReloader, error) {
	reloader := &CertReloader{
		certPath:      certPath,
		keyPath:       keyPath,
		checkInterval: 2 * time.Second,
	}
	if err := reloader.reloadLocked(); err != nil {
		return nil, err
	}
	reloader.lastCheck = time.Now()
	return reloader, nil
}

// GetCertificate implements tls.Config.GetCertificate with throttled mtime/size checks.
// On reload errors (e.g., partial write), the previously valid certificate continues serving.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	now := time.Now()
	r.mu.RLock()
	if now.Sub(r.lastCheck) < r.checkInterval && r.cert != nil {
		cert := r.cert
		r.mu.RUnlock()
		return cert, nil
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	if now.Sub(r.lastCheck) < r.checkInterval && r.cert != nil {
		return r.cert, nil
	}
	r.lastCheck = now

	certInfo, certErr := os.Stat(r.certPath)
	keyInfo, keyErr := os.Stat(r.keyPath)
	if certErr != nil || keyErr != nil {
		return r.cert, nil
	}
	if certInfo.ModTime().Equal(r.certMod) && certInfo.Size() == r.certSize &&
		keyInfo.ModTime().Equal(r.keyMod) && keyInfo.Size() == r.keySize {
		return r.cert, nil
	}
	if err := r.reloadLocked(); err != nil {
		log.Printf("reload HTTPS certificate failed (keeping previous): %v", err)
	}
	return r.cert, nil
}

func (r *CertReloader) reloadLocked() error {
	certInfo, err := os.Stat(r.certPath)
	if err != nil {
		return err
	}
	keyInfo, err := os.Stat(r.keyPath)
	if err != nil {
		return err
	}
	pair, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return err
	}
	r.cert = &pair
	r.certMod, r.certSize = certInfo.ModTime(), certInfo.Size()
	r.keyMod, r.keySize = keyInfo.ModTime(), keyInfo.Size()
	return nil
}
