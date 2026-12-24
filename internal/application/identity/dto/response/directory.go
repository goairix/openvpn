// Package response defines output DTOs for identity directory use cases.
package response

import idmodel "github.com/goairix/openvpn/internal/domain/identity/model"

// LDAPConfigResponse returns sanitized LDAP settings and current sync status without exposing passwords.
type LDAPConfigResponse struct {
	Config               idmodel.LDAPConfig          `json:"Config"`
	HasPassword          bool                        `json:"HasPassword"`
	EncryptionConfigured bool                        `json:"EncryptionConfigured"`
	PasswordEncrypted    bool                        `json:"PasswordEncrypted"`
	SyncStatus           idmodel.DirectorySyncStatus `json:"SyncStatus"`
	DecryptError         string                      `json:"DecryptError,omitempty"`
}

// LDAPTestResponse returns object counts fetched during a live LDAP connectivity test.
type LDAPTestResponse struct {
	Users       int `json:"Users"`
	Departments int `json:"Departments"`
	Groups      int `json:"Groups"`
}
