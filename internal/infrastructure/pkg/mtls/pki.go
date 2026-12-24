// Package mtls provides an isolated pure-Go ECDSA P-256 management-plane CA and TLS 1.3 mTLS
// configuration for control-plane to remote-gateway RPCs (strictly separated from OpenVPN client PKI).
package mtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
)

const (
	// DefaultAdminClientCN is the mandatory client certificate CommonName enforced by remote gateways.
	DefaultAdminClientCN = "openvpn-admin"
	caValidity           = 10 * 365 * 24 * time.Hour
	clientValidity       = 3 * 365 * 24 * time.Hour
	gatewayValidity      = 2 * 365 * 24 * time.Hour
)

// GenerateManagementPKI creates a fresh isolated ECDSA P-256 management CA and control-plane client certificate.
func GenerateManagementPKI() (caCertPEM, caKeyPEM, clientCertPEM, clientKeyPEM []byte, err error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	caSerial, err := newSerial()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "OpenVPN Management Control-Plane CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(caValidity),
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	caKeyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	caCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caKeyDER})

	// Issue control-plane client certificate (CN=openvpn-admin).
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	clientSerial, err := newSerial()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	clientTmpl := &x509.Certificate{
		SerialNumber:          clientSerial,
		Subject:               pkix.Name{CommonName: DefaultAdminClientCN},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(clientValidity),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTmpl, caCert, &clientKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	clientKeyDER, err := x509.MarshalECPrivateKey(clientKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	clientCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER})
	clientKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: clientKeyDER})
	return caCertPEM, caKeyPEM, clientCertPEM, clientKeyPEM, nil
}

// IssueGatewayServerCert signs a TLS server certificate for one remote gateway node with DNS/IP SANs.
// The caller must never persist the returned keyPEM in the database or audit logs.
func IssueGatewayServerCert(caCertPEM, caKeyPEM []byte, gatewayID string, hosts []string) (certPEM, keyPEM []byte, fingerprint string, expiresAt time.Time, err error) {
	caCert, caKey, err := parseCAPair(caCertPEM, caKeyPEM)
	if err != nil {
		return nil, nil, "", time.Time{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", time.Time{}, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, nil, "", time.Time{}, err
	}
	now := time.Now().UTC()
	expiresAt = now.Add(gatewayValidity)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "gw-" + strings.TrimSpace(gatewayID)},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              expiresAt,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, raw := range hosts {
		h := strings.TrimSpace(raw)
		if h == "" {
			continue
		}
		if hostOnly, _, splitErr := net.SplitHostPort(h); splitErr == nil {
			h = hostOnly
		}
		h = strings.Trim(h, "[]")
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	if len(tmpl.IPAddresses) == 0 && len(tmpl.DNSNames) == 0 {
		return nil, nil, "", time.Time{}, errors.New("at least one gateway host or IP SAN is required")
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, "", time.Time{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, "", time.Time{}, err
	}
	sum := sha256.Sum256(der)
	fingerprint = hex.EncodeToString(sum[:])
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, fingerprint, expiresAt, nil
}

// ClientTLSConfig builds a TLS 1.3 mutual-TLS client configuration pinned exclusively to the management CA.
func ClientTLSConfig(caCertPEM, clientCertPEM, clientKeyPEM []byte, serverName string) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caCertPEM) {
		return nil, errors.New("invalid management CA certificate PEM")
	}
	cert, err := tls.X509KeyPair(clientCertPEM, clientKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("load management client keypair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      pool,
		Certificates: []tls.Certificate{cert},
		ServerName:   strings.TrimSpace(serverName),
	}, nil
}

// ServerTLSConfig builds a TLS 1.3 mutual-TLS server configuration requiring a client cert signed by
// the management CA with CommonName strictly equal to allowedClientCN (defaults to DefaultAdminClientCN).
func ServerTLSConfig(caCertPEM, serverCertPEM, serverKeyPEM []byte, allowedClientCN string) (*tls.Config, error) {
	if strings.TrimSpace(allowedClientCN) == "" {
		allowedClientCN = DefaultAdminClientCN
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caCertPEM) {
		return nil, errors.New("invalid management CA certificate PEM")
	}
	cert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("load gateway server keypair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		Certificates: []tls.Certificate{cert},
		VerifyPeerCertificate: func(_ [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
				return errors.New("missing verified client certificate chain")
			}
			leaf := verifiedChains[0][0]
			if leaf.Subject.CommonName != allowedClientCN {
				return fmt.Errorf("client certificate CN %q is not authorized (want %q)", leaf.Subject.CommonName, allowedClientCN)
			}
			return nil
		},
	}, nil
}

func parseCAPair(certPEM, keyPEM []byte) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cBlk, _ := pem.Decode(certPEM)
	if cBlk == nil {
		return nil, nil, errors.New("invalid management CA cert PEM")
	}
	cert, err := x509.ParseCertificate(cBlk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	kBlk, _ := pem.Decode(keyPEM)
	if kBlk == nil {
		return nil, nil, errors.New("invalid management CA key PEM")
	}
	key, err := x509.ParseECPrivateKey(kBlk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func newSerial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	return n.Add(n, big.NewInt(1)), nil
}
