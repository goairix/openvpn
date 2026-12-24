package model

import (
	"slices"
	"strings"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// ExitNodeConfig controls which users, departments, or directory groups may use the gateway as a public internet Exit Node.
// Private RFC 1918 / CGNAT / ULA destinations remain strictly default-deny unless explicitly granted as resources.
type ExitNodeConfig struct {
	Enabled            bool     `json:"Enabled"`
	AllowedUsers       []string `json:"AllowedUsers"`
	AllowedDepartments []string `json:"AllowedDepartments"`
	AllowedGroups      []string `json:"AllowedGroups"`
	EnableIPv6         bool     `json:"EnableIPv6"`
}

// Normalize canonicalizes ExitNodeConfig subject slices.
func (c *ExitNodeConfig) Normalize() {
	c.AllowedUsers = normalizeIDList(c.AllowedUsers)
	c.AllowedDepartments = normalizeIDList(c.AllowedDepartments)
	c.AllowedGroups = normalizeIDList(c.AllowedGroups)
}

// SiteRoute defines an explicit, auditable L3/L4 Site-to-Site forwarding policy between two dedicated access nodes.
type SiteRoute struct {
	ID            string                 `json:"ID"`
	Name          string                 `json:"Name"`
	SourceSiteID  string                 `json:"SourceSiteID"`
	DestSiteID    string                 `json:"DestSiteID"`
	Ports         []valueobject.PortRule `json:"Ports,omitempty"`
	Bidirectional bool                   `json:"Bidirectional"`
	Enabled       bool                   `json:"Enabled"`
	Description   string                 `json:"Description,omitempty"`
}

// NormalizeAndValidate validates a SiteRoute before persistence.
func (r *SiteRoute) NormalizeAndValidate() error {
	r.ID = strings.TrimSpace(r.ID)
	r.Name = strings.TrimSpace(r.Name)
	r.SourceSiteID = strings.TrimSpace(r.SourceSiteID)
	r.DestSiteID = strings.TrimSpace(r.DestSiteID)
	r.Description = strings.TrimSpace(r.Description)
	if r.Name == "" || len(r.Name) > 80 {
		return neterr.ErrInvalidSite.WithMessage("站点互联策略名称不能为空且不超过 80 字符")
	}
	if r.SourceSiteID == "" || r.DestSiteID == "" {
		return neterr.ErrInvalidSite.WithMessage("源接入节点和目标接入节点均不能为空")
	}
	if r.SourceSiteID == r.DestSiteID {
		return neterr.ErrInvalidSite.WithMessage("源接入节点与目标接入节点不能相同")
	}
	if len(r.Description) > 256 {
		r.Description = r.Description[:256]
	}
	for i := range r.Ports {
		r.Ports[i].Protocol = strings.ToLower(strings.TrimSpace(r.Ports[i].Protocol))
		if err := r.Ports[i].Validate(); err != nil {
			return neterr.ErrInvalidSite.WithMessage("站点互联端口规则无效: " + err.Error())
		}
	}
	return nil
}

func normalizeIDList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}
