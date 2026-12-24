// Package credential manages the CA, device profiles and revocation material.
package credential

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/goairix/openvpn/internal/infrastructure/runtime/instance"
)

const (
	// ClientCertRenewalWindow triggers automatic certificate renewal when an account profile is re-downloaded close to expiry.
	ClientCertRenewalWindow = 30 * 24 * time.Hour
	// ServerCertRenewalWindow triggers automatic OpenVPN server certificate renewal before the 825-day cert expires.
	ServerCertRenewalWindow = 90 * 24 * time.Hour
)

var (
	deviceName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	remoteHost = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$`)
)

type material struct {
	Cert []byte
	Key  []byte
	// PriorCerts retains superseded unexpired certificates so a later Revoke() includes
	// all issued serial numbers for this device in the CRL.
	PriorCerts [][]byte `json:",omitempty"`
	// DeliverUntil limits retention of a device key used to assemble its profile.
	DeliverUntil time.Time
	// AccountProfile marks material retained for authenticated account downloads.
	AccountProfile bool
	// TLSCryptV2ClientPEM caches the per-device wrapped OpenVPN tls-crypt-v2 client key PEM.
	TLSCryptV2ClientPEM []byte `json:",omitempty"`
}

type records struct {
	CA            material
	Server        material
	TLSCryptV2Key []byte `json:",omitempty"`
	Devices       map[string]material
	Revoked       map[string]time.Time
}

// PKI serializes mutations to the on-disk CA and device records.
type PKI struct {
	dir string
	mu  sync.Mutex
}

// Open initializes or reopens the instance PKI and reconciles public files.
func Open(dir string) (*PKI, error) {
	if err := os.MkdirAll(filepath.Join(dir, "ccd"), 0700); err != nil {
		return nil, err
	}
	p := &PKI{dir: dir}
	state, err := p.read()
	if errors.Is(err, os.ErrNotExist) {
		for _, name := range []string{"ca.crt", "server.crt", "server.key", "crl.pem"} {
			if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("PKI state is missing but %s exists", name)
			}
		}
		state = records{Devices: make(map[string]material), Revoked: make(map[string]time.Time)}
		state.CA, err = generate("OpenVPN CA", material{}, true, 3650*24*time.Hour, 0)
		if err != nil {
			return nil, err
		}
		state.Server, err = generate("openvpn", state.CA, false, 825*24*time.Hour, x509.ExtKeyUsageServerAuth)
		if err != nil {
			return nil, err
		}
		if err := p.save(state); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	for _, item := range []struct {
		name, kind string
		data       []byte
	}{
		{"ca.crt", "CERTIFICATE", state.CA.Cert},
		{"server.crt", "CERTIFICATE", state.Server.Cert},
		{"server.key", "EC PRIVATE KEY", state.Server.Key},
	} {
		if err := instance.WriteFile(filepath.Join(dir, item.name), pem.EncodeToMemory(&pem.Block{Type: item.kind, Bytes: item.data}), 0600); err != nil {
			return nil, err
		}
	}
	if err := p.writeCRL(state); err != nil {
		return nil, err
	}
	if len(state.TLSCryptV2Key) != TLSCryptV2ServerKeySize {
		key, err := GenerateTLSCryptV2ServerKey()
		if err != nil {
			return nil, err
		}
		state.TLSCryptV2Key = key
		if err := p.save(state); err != nil {
			return nil, err
		}
	}
	srvPEM, err := EncodeTLSCryptV2ServerKeyPEM(state.TLSCryptV2Key)
	if err != nil {
		return nil, err
	}
	if err := instance.WriteFile(filepath.Join(dir, "tls-crypt-v2.key"), srvPEM, 0600); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *PKI) read() (records, error) {
	var state records
	data, err := os.ReadFile(filepath.Join(p.dir, "pki.json"))
	if err != nil {
		return state, err
	}
	return state, json.Unmarshal(data, &state)
}

func (p *PKI) save(state records) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return instance.WriteFile(filepath.Join(p.dir, "pki.json"), data, 0600)
}

func generate(name string, issuer material, ca bool, validity time.Duration, usage x509.ExtKeyUsage) (material, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return material{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return material{}, err
	}
	serial.Add(serial, big.NewInt(1))
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(validity),
		BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	parent, signer := template, key
	if ca {
		template.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		template.MaxPathLenZero = true
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{usage}
		parent, err = x509.ParseCertificate(issuer.Cert)
		if err != nil {
			return material{}, err
		}
		signer, err = x509.ParseECPrivateKey(issuer.Key)
		if err != nil {
			return material{}, err
		}
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		return material{}, err
	}
	data, err := x509.MarshalECPrivateKey(key)
	return material{Cert: cert, Key: data}, err
}

// Issue returns the same device identity on retries and refuses revoked identities.
func (p *PKI) Issue(name, host string, port uint16) (string, error) {
	return p.IssueProfile(name, host, port, false, "udp", 0)
}

// IssueAccount issues a reusable credential for the account's stable VPN identity.
func (p *PKI) IssueAccount(name, host string, port uint16) (string, error) {
	return p.IssueProfile(name, host, port, true, "udp", 0)
}

// ProfileOptions configures optional OpenVPN profile directives during export.
type ProfileOptions struct {
	Account      bool
	Protocol     string
	MTU          int
	TLSCryptV2   bool
	ExtraRemotes []instance.RemoteEndpoint
}

// IssueProfile exports the stored identity using the current transport and tunnel MTU.
func (p *PKI) IssueProfile(name, host string, port uint16, account bool, protocol string, mtu int) (string, error) {
	return p.IssueProfileWithOptions(name, host, port, ProfileOptions{
		Account:  account,
		Protocol: protocol,
		MTU:      mtu,
	})
}

// IssueProfileWithOptions exports the stored identity with optional tls-crypt-v2 and multi-remote <connection> blocks.
func (p *PKI) IssueProfileWithOptions(name, host string, port uint16, opts ProfileOptions) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !deviceName.MatchString(name) || name == "DEFAULT" || !remoteHost.MatchString(host) || port == 0 {
		return "", fmt.Errorf("invalid device name or VPN endpoint")
	}
	state, err := p.read()
	if err != nil {
		return "", err
	}
	if _, revoked := state.Revoked[name]; revoked {
		return "", fmt.Errorf("device is revoked")
	}
	device, exists := state.Devices[name]
	if exists && device.AccountProfile != opts.Account {
		return "", fmt.Errorf("VPN credential type conflicts with existing record")
	}
	var priorCerts [][]byte
	if exists && len(device.Cert) > 0 {
		priorCerts = append(priorCerts, device.PriorCerts...)
		if opts.Account {
			cert, err := x509.ParseCertificate(device.Cert)
			if err != nil {
				return "", err
			}
			if time.Until(cert.NotAfter) < ClientCertRenewalWindow {
				if time.Now().Before(cert.NotAfter) {
					priorCerts = append(priorCerts, device.Cert)
				}
				exists = false
			}
		}
	}
	if exists && (len(device.Key) == 0 || (!opts.Account && !time.Now().Before(device.DeliverUntil))) {
		return "", fmt.Errorf("device profile delivery has expired")
	}
	dirty := false
	if !exists {
		device, err = generate(name, state.CA, false, 365*24*time.Hour, x509.ExtKeyUsageClientAuth)
		if err != nil {
			return "", err
		}
		// Retain only still-unexpired prior certificates to bound state growth.
		for _, raw := range priorCerts {
			if c, parseErr := x509.ParseCertificate(raw); parseErr == nil && time.Now().Before(c.NotAfter) {
				device.PriorCerts = append(device.PriorCerts, raw)
			}
		}
		device.AccountProfile = opts.Account
		if !opts.Account {
			device.DeliverUntil = time.Now().UTC().Add(15 * time.Minute)
		}
		dirty = true
	}
	if opts.TLSCryptV2 && len(device.TLSCryptV2ClientPEM) == 0 {
		if len(state.TLSCryptV2Key) != TLSCryptV2ServerKeySize {
			key, genErr := GenerateTLSCryptV2ServerKey()
			if genErr != nil {
				return "", genErr
			}
			state.TLSCryptV2Key = key
		}
		clientPEM, wrapErr := WrapTLSCryptV2ClientKey(state.TLSCryptV2Key, []byte(name))
		if wrapErr != nil {
			return "", wrapErr
		}
		device.TLSCryptV2ClientPEM = clientPEM
		dirty = true
	}
	if dirty {
		state.Devices[name] = device
		if err := p.save(state); err != nil {
			return "", err
		}
	}

	protoLine := func(p string) string {
		if p == "tcp" {
			return "tcp4-client"
		}
		return "udp4"
	}
	remoteSection := ""
	if len(opts.ExtraRemotes) == 0 {
		remoteSection = fmt.Sprintf("proto %s\nremote %s %d\n", protoLine(opts.Protocol), host, port)
	} else {
		remoteSection = fmt.Sprintf("<connection>\nproto %s\nremote %s %d\n</connection>\n", protoLine(opts.Protocol), host, port)
		for _, r := range opts.ExtraRemotes {
			if !remoteHost.MatchString(r.Host) || r.Port == 0 {
				return "", fmt.Errorf("invalid extra remote endpoint %q:%d", r.Host, r.Port)
			}
			remoteSection += fmt.Sprintf("<connection>\nproto %s\nremote %s %d\n</connection>\n", protoLine(r.Protocol), r.Host, r.Port)
		}
	}
	tunnelOption := ""
	if opts.MTU > 0 {
		tunnelOption = fmt.Sprintf("tun-mtu %d\n", opts.MTU)
	}
	tlsCryptSection := ""
	if opts.TLSCryptV2 && len(device.TLSCryptV2ClientPEM) > 0 {
		tlsCryptSection = fmt.Sprintf("<tls-crypt-v2>\n%s</tls-crypt-v2>\n", device.TLSCryptV2ClientPEM)
	}
	// When <connection> blocks are present, OpenVPN 2.6 requires connection-scoped directives
	// (such as tun-mtu and <tls-crypt-v2>) to appear BEFORE the first <connection> block.
	if len(opts.ExtraRemotes) > 0 {
		return fmt.Sprintf("client\ndev tun\n%s%s%sremote-cert-tls server\nverify-x509-name openvpn name\n<ca>\n%s</ca>\n<cert>\n%s</cert>\n<key>\n%s</key>\n",
			tunnelOption, tlsCryptSection, remoteSection,
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: state.CA.Cert}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: device.Cert}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: device.Key})), nil
	}
	return fmt.Sprintf("client\ndev tun\n%s%sremote-cert-tls server\nverify-x509-name openvpn name\n<ca>\n%s</ca>\n<cert>\n%s</cert>\n<key>\n%s</key>\n%s",
		remoteSection, tunnelOption,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: state.CA.Cert}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: device.Cert}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: device.Key}),
		tlsCryptSection), nil
}

// Revoke saves the permanent revocation before regenerating the CRL.
func (p *PKI) Revoke(name string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	state, err := p.read()
	if err != nil {
		return err
	}
	if _, exists := state.Devices[name]; !exists {
		return nil
	}
	if _, revoked := state.Revoked[name]; !revoked {
		state.Revoked[name] = time.Now().UTC()
		device := state.Devices[name]
		device.Key = nil
		device.TLSCryptV2ClientPEM = nil
		state.Devices[name] = device
		if err := p.save(state); err != nil {
			return err
		}
	}
	return p.writeCRL(state)
}

func (p *PKI) writeCRL(state records) error {
	issuer, err := x509.ParseCertificate(state.CA.Cert)
	if err != nil {
		return err
	}
	signer, err := x509.ParseECPrivateKey(state.CA.Key)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	list := &x509.RevocationList{Number: big.NewInt(now.UnixNano()), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(30 * 24 * time.Hour)}
	for name, revoked := range state.Revoked {
		record := state.Devices[name]
		certs := make([][]byte, 0, 1+len(record.PriorCerts))
		if len(record.Cert) > 0 {
			certs = append(certs, record.Cert)
		}
		certs = append(certs, record.PriorCerts...)
		for _, raw := range certs {
			cert, err := x509.ParseCertificate(raw)
			if err != nil {
				return err
			}
			list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: cert.SerialNumber, RevocationTime: revoked})
		}
	}
	sort.Slice(list.RevokedCertificateEntries, func(i, j int) bool {
		return list.RevokedCertificateEntries[i].SerialNumber.Cmp(list.RevokedCertificateEntries[j].SerialNumber) < 0
	})
	der, err := x509.CreateRevocationList(rand.Reader, list, issuer, signer)
	if err != nil {
		return err
	}
	return instance.WriteFile(filepath.Join(p.dir, "crl.pem"), pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), 0600)
}

// RefreshCRL rewrites the public revocation list from the durable revocation records.
func (p *PKI) RefreshCRL() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	state, err := p.read()
	if err != nil {
		return err
	}
	return p.writeCRL(state)
}

// ServerCertExpiry returns the NotAfter timestamp of the managed OpenVPN server certificate.
func (p *PKI) ServerCertExpiry() (time.Time, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	state, err := p.read()
	if err != nil {
		return time.Time{}, err
	}
	cert, err := x509.ParseCertificate(state.Server.Cert)
	if err != nil {
		return time.Time{}, err
	}
	return cert.NotAfter, nil
}

// RenewServerCertIfNeeded re-issues the OpenVPN server certificate using the existing CA
// when its remaining validity drops below threshold, returning true when renewed.
func (p *PKI) RenewServerCertIfNeeded(threshold time.Duration) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	state, err := p.read()
	if err != nil {
		return false, err
	}
	cert, err := x509.ParseCertificate(state.Server.Cert)
	if err != nil {
		return false, err
	}
	if time.Until(cert.NotAfter) >= threshold {
		return false, nil
	}
	renewed, err := generate("openvpn", state.CA, false, 825*24*time.Hour, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return false, err
	}
	state.Server = renewed
	if err := p.save(state); err != nil {
		return false, err
	}
	if err := instance.WriteFile(filepath.Join(p.dir, "server.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: state.Server.Cert}), 0600); err != nil {
		return false, err
	}
	if err := instance.WriteFile(filepath.Join(p.dir, "server.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: state.Server.Key}), 0600); err != nil {
		return false, err
	}
	return true, nil
}

// DeviceCertExpiry returns the certificate NotAfter timestamp for an active, non-revoked device.
func (p *PKI) DeviceCertExpiry(name string) (time.Time, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !deviceName.MatchString(name) {
		return time.Time{}, false, nil
	}
	state, err := p.read()
	if err != nil {
		return time.Time{}, false, err
	}
	if _, revoked := state.Revoked[name]; revoked {
		return time.Time{}, false, nil
	}
	device, exists := state.Devices[name]
	if !exists || len(device.Cert) == 0 {
		return time.Time{}, false, nil
	}
	cert, err := x509.ParseCertificate(device.Cert)
	if err != nil {
		return time.Time{}, false, err
	}
	return cert.NotAfter, true, nil
}

// PurgeExpiredDelivery removes expired device private keys while retaining certificate metadata.
func (p *PKI) PurgeExpiredDelivery() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	state, err := p.read()
	if err != nil {
		return err
	}
	now := time.Now()
	changed := false
	for name, device := range state.Devices {
		if !device.AccountProfile && len(device.Key) != 0 && !now.Before(device.DeliverUntil) {
			device.Key = nil
			state.Devices[name] = device
			changed = true
		}
	}
	if changed {
		return p.save(state)
	}
	return nil
}
