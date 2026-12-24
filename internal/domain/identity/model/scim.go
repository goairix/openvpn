package model

// SCIMTokenPrefix identifies SCIM 2.0 inbound provisioning bearer tokens.
const SCIMTokenPrefix = "gax_scim_"

// SCIMConfig holds persisted SCIM 2.0 inbound provisioning settings (never stores plaintext token).
type SCIMConfig struct {
	Enabled     bool   `json:"Enabled"`
	SourceID    string `json:"SourceID"`
	TokenPrefix string `json:"TokenPrefix,omitempty"`
	TokenHash   string `json:"-"`
}

// EffectiveSourceID returns SourceID or default "scim".
func (c SCIMConfig) EffectiveSourceID() string {
	if c.SourceID == "" {
		return "scim"
	}
	return c.SourceID
}

// SCIMConfigView is the sanitized admin UI view of SCIM 2.0 settings.
type SCIMConfigView struct {
	Enabled     bool   `json:"Enabled"`
	SourceID    string `json:"SourceID"`
	HasToken    bool   `json:"HasToken"`
	TokenPrefix string `json:"TokenPrefix,omitempty"`
	Endpoint    string `json:"Endpoint"`
}

// SCIMTokenIssued returns a newly generated/rotated SCIM bearer token once.
type SCIMTokenIssued struct {
	Token  string         `json:"Token"`
	Config SCIMConfigView `json:"Config"`
}

// SCIMName is the RFC 7643 name sub-attribute.
type SCIMName struct {
	Formatted  string `json:"formatted,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

// SCIMEmail is an RFC 7643 email multi-valued attribute entry.
type SCIMEmail struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

// SCIMMeta is the RFC 7643 resource metadata object.
type SCIMMeta struct {
	ResourceType string `json:"resourceType"`
	Location     string `json:"location,omitempty"`
}

// SCIMUser is the RFC 7643 User resource representation.
type SCIMUser struct {
	Schemas     []string    `json:"schemas"`
	ID          string      `json:"id,omitempty"`
	ExternalID  string      `json:"externalId,omitempty"`
	UserName    string      `json:"userName"`
	DisplayName string      `json:"displayName,omitempty"`
	Name        *SCIMName   `json:"name,omitempty"`
	Emails      []SCIMEmail `json:"emails,omitempty"`
	Active      *bool       `json:"active,omitempty"`
	Meta        *SCIMMeta   `json:"meta,omitempty"`
}

// SCIMGroupMember references one User inside a SCIM Group.
type SCIMGroupMember struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
}

// SCIMGroup is the RFC 7643 Group resource representation.
type SCIMGroup struct {
	Schemas     []string          `json:"schemas"`
	ID          string            `json:"id,omitempty"`
	ExternalID  string            `json:"externalId,omitempty"`
	DisplayName string            `json:"displayName"`
	Members     []SCIMGroupMember `json:"members,omitempty"`
	Meta        *SCIMMeta         `json:"meta,omitempty"`
}

// SCIMPatchOperation is one operation in an RFC 7644 PatchOp request.
type SCIMPatchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path,omitempty"`
	Value any    `json:"value,omitempty"`
}

// SCIMPatchRequest is the RFC 7644 PatchOp envelope.
type SCIMPatchRequest struct {
	Schemas    []string             `json:"schemas"`
	Operations []SCIMPatchOperation `json:"Operations"`
}

// SCIMListResponse is the RFC 7644 ListResponse envelope.
type SCIMListResponse struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    any      `json:"Resources"`
}
