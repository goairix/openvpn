// Package provider holds Wire provider functions for shared infrastructure, persistence, adapters, and servers.
package provider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/directory"
)

// AdminConfig holds all validated startup settings for the openvpn-admin control-plane application.
type AdminConfig struct {
	ListenAddr           string
	DatabasePath         string
	Driver               string
	DSNFile              string
	GatewaySocket        string
	StaticDir            string
	PasswordFile         string
	PasswordOverride     string // Optional in-memory password override for tests.
	CertPath             string
	KeyPath              string
	TrustedProxiesRaw    string
	EncryptionKeyFile    string
	MetricsAddr          string
	MetricsTokenFile     string
	HistoryRetentionDays int
	EnableSNIMux         bool
	ClientReleasesDir    string
	DefaultLDAP          idmodel.LDAPConfig
}

// Lifetime owns acquired startup resources and guarantees reverse-order release on startup error or Close.
type Lifetime struct {
	mu        sync.Mutex
	closers   []func() error
	closeOnce sync.Once
	closeErr  error
}

// Own registers a cleanup function to be invoked in LIFO order when the application rolls back or closes.
func (l *Lifetime) Own(closeFn func() error) {
	if l == nil || closeFn == nil {
		return
	}
	l.mu.Lock()
	l.closers = append(l.closers, closeFn)
	l.mu.Unlock()
}

// Close releases all registered resources once in reverse acquisition order.
func (l *Lifetime) Close() error {
	if l == nil {
		return nil
	}
	l.closeOnce.Do(func() {
		l.mu.Lock()
		closers := slices.Clone(l.closers)
		l.mu.Unlock()
		for _, fn := range slices.Backward(closers) {
			l.closeErr = errors.Join(l.closeErr, fn())
		}
	})
	return l.closeErr
}

// SecureCookieFlag distinguishes the HTTPS cookie flag from arbitrary bool parameters in Wire.
type SecureCookieFlag bool

// MetricsToken holds the optional validated bearer token protecting /metrics.
type MetricsToken string

// MetricsListener wraps the synchronously bound optional TCP listener for /metrics.
type MetricsListener struct {
	Listener net.Listener
}

// TrustedProxies wraps parsed X-Forwarded-For proxy prefixes for Wire type disambiguation.
type TrustedProxies []netip.Prefix

// InitialAdminPassword carries the validated bootstrap super-admin password.
type InitialAdminPassword string

// DefaultLDAPConfig wraps directory.LDAP for transitional repository constructors.
type DefaultLDAPConfig struct {
	Config directory.LDAP
}

// ToLegacyLDAP converts a domain LDAPConfig into directory.LDAP.
func ToLegacyLDAP(c idmodel.LDAPConfig) directory.LDAP {
	return directory.LDAP{
		ID:               c.ID,
		URL:              c.URL,
		StartTLS:         c.StartTLS,
		BindDN:           c.BindDN,
		Password:         c.Password,
		PasswordFile:     c.PasswordFile,
		BaseDN:           c.BaseDN,
		UserFilter:       c.UserFilter,
		GroupFilter:      c.GroupFilter,
		DepartmentFilter: c.DepartmentFilter,
		Fields: directory.LDAPFields{
			UserID:           c.Fields.UserID,
			Username:         c.Fields.Username,
			UserName:         c.Fields.UserName,
			UserDepartment:   c.Fields.UserDepartment,
			DepartmentID:     c.Fields.DepartmentID,
			DepartmentName:   c.Fields.DepartmentName,
			DepartmentParent: c.Fields.DepartmentParent,
			GroupID:          c.Fields.GroupID,
			GroupName:        c.Fields.GroupName,
			GroupMember:      c.Fields.GroupMember,
			GroupMemberBy:    c.Fields.GroupMemberBy,
			Disabled:         c.Fields.Disabled,
			DisabledValue:    c.Fields.DisabledValue,
		},
		SyncIntervalMinutes: c.SyncIntervalMinutes,
	}
}

// ReadPostgresDSN reads and trims the PostgreSQL connection string file.
func ReadPostgresDSN(path string) (string, error) {
	dsn, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read PostgreSQL DSN file: %w", err)
	}
	return strings.TrimSpace(string(dsn)), nil
}

// ContextOrBackground ensures a non-nil context.
func ContextOrBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}
