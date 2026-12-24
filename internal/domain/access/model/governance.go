package model

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
)

// TargetKind identifies whether a Grant targets a single Resource or a ResourceGroup.
type TargetKind string

const (
	// TargetResource targets one named IPv4 network resource.
	TargetResource TargetKind = "resource"
	// TargetGroup targets a flat collection of resources that expands dynamically during compilation.
	TargetGroup TargetKind = "group"
)

// Effective treats legacy empty TargetKind values as TargetResource.
func (k TargetKind) Effective() TargetKind {
	if k == "" {
		return TargetResource
	}
	return k
}

// Valid reports whether k is empty or a supported TargetKind.
func (k TargetKind) Valid() bool {
	return k == "" || k == TargetResource || k == TargetGroup
}

const (
	// MaxTagsPerObject caps the number of normalized labels attached to a resource or group.
	MaxTagsPerObject = 16
	// MaxTagLength caps the rune length of one label.
	MaxTagLength = 32
	// MaxOwnersPerObject caps the number of designated approvers/reviewers per resource or group.
	MaxOwnersPerObject = 10
	// DefaultJITMaxGrantTTLHours is used when MaxGrantTTLHours is unset (0).
	DefaultJITMaxGrantTTLHours = 24
	// MaxAllowedJITTTLHours bounds JIT self-service request duration (30 days).
	MaxAllowedJITTTLHours = 720
	// MaxTemplateTTLHours bounds AccessTemplate DefaultTTLHours (365 days).
	MaxTemplateTTLHours = 365 * 24
)

// ResourceMeta attaches zero-trust governance attributes to a named network resource.
type ResourceMeta struct {
	Description      string   `json:",omitempty"`
	Tags             []string `json:",omitempty"`
	OwnerIDs         []string `json:",omitempty"`
	Requestable      bool     `json:",omitempty"`
	MaxGrantTTLHours int      `json:",omitempty"`
	RequireStepUp    bool     `json:",omitempty"`
	// GatewayGroupID is reserved for M3 multi-gateway routing; empty uses the default gateway.
	GatewayGroupID string `json:",omitempty"`
	// AllowICMP explicitly permits ICMPv4/ICMPv6 Echo Request/Reply diagnostics to this resource even under L4 port limits.
	AllowICMP bool `json:",omitempty"`
}

// IsEmpty reports whether all governance metadata fields are at their zero values.
func (m ResourceMeta) IsEmpty() bool {
	return strings.TrimSpace(m.Description) == "" &&
		len(m.Tags) == 0 &&
		len(m.OwnerIDs) == 0 &&
		!m.Requestable &&
		m.MaxGrantTTLHours == 0 &&
		!m.RequireStepUp &&
		strings.TrimSpace(m.GatewayGroupID) == "" &&
		!m.AllowICMP
}

// NormalizeAndValidate sanitizes tags, owners, and bounds on ResourceMeta.
func (m *ResourceMeta) NormalizeAndValidate() error {
	m.Description = strings.TrimSpace(m.Description)
	if utf8.RuneCountInString(m.Description) > 256 {
		return accesserr.ErrInvalidResourceMeta.WithMessage("资源描述不能超过 256 个字符")
	}
	tags, err := normalizeTags(m.Tags)
	if err != nil {
		return accesserr.ErrInvalidResourceMeta.WithMessage(err.Error())
	}
	m.Tags = tags
	owners, err := normalizeStringIDs(m.OwnerIDs, MaxOwnersPerObject, "资源负责人")
	if err != nil {
		return accesserr.ErrInvalidResourceMeta.WithMessage(err.Error())
	}
	m.OwnerIDs = owners
	if m.MaxGrantTTLHours < 0 || m.MaxGrantTTLHours > MaxAllowedJITTTLHours {
		return accesserr.ErrInvalidResourceMeta.WithMessage(fmt.Sprintf("单次最长申请时长须在 0–%d 小时之间", MaxAllowedJITTTLHours))
	}
	m.GatewayGroupID = strings.TrimSpace(m.GatewayGroupID)
	return nil
}

// EffectiveMaxGrantTTLHours returns the effective JIT duration ceiling in hours.
func (m ResourceMeta) EffectiveMaxGrantTTLHours() int {
	if m.MaxGrantTTLHours <= 0 {
		return DefaultJITMaxGrantTTLHours
	}
	return m.MaxGrantTTLHours
}

// ResourceGroup is a flat, non-nested collection of network resources that can be granted as one unit.
type ResourceGroup struct {
	ID               string   `json:"ID"`
	Name             string   `json:"Name"`
	Description      string   `json:",omitempty"`
	ResourceIDs      []string `json:",omitempty"`
	Tags             []string `json:",omitempty"`
	OwnerIDs         []string `json:",omitempty"`
	Requestable      bool     `json:",omitempty"`
	MaxGrantTTLHours int      `json:",omitempty"`
	RequireStepUp    bool     `json:",omitempty"`
	// GatewayGroupID is reserved for M3 multi-gateway routing; empty uses the default gateway.
	GatewayGroupID string `json:",omitempty"`
}

// NormalizeAndValidate canonicalizes fields and validates ResourceGroup constraints.
func (g *ResourceGroup) NormalizeAndValidate() error {
	g.ID = strings.TrimSpace(g.ID)
	g.Name = strings.TrimSpace(g.Name)
	if g.Name == "" || utf8.RuneCountInString(g.Name) > 64 {
		return accesserr.ErrInvalidResourceGroup.WithMessage("资源组名称不能为空且不超过 64 个字符")
	}
	g.Description = strings.TrimSpace(g.Description)
	if utf8.RuneCountInString(g.Description) > 256 {
		return accesserr.ErrInvalidResourceGroup.WithMessage("资源组描述不能超过 256 个字符")
	}
	g.ResourceIDs = dedupeSortedStrings(g.ResourceIDs)
	tags, err := normalizeTags(g.Tags)
	if err != nil {
		return accesserr.ErrInvalidResourceGroup.WithMessage(err.Error())
	}
	g.Tags = tags
	owners, err := normalizeStringIDs(g.OwnerIDs, MaxOwnersPerObject, "资源组负责人")
	if err != nil {
		return accesserr.ErrInvalidResourceGroup.WithMessage(err.Error())
	}
	g.OwnerIDs = owners
	if g.MaxGrantTTLHours < 0 || g.MaxGrantTTLHours > MaxAllowedJITTTLHours {
		return accesserr.ErrInvalidResourceGroup.WithMessage(fmt.Sprintf("单次最长申请时长须在 0–%d 小时之间", MaxAllowedJITTTLHours))
	}
	g.GatewayGroupID = strings.TrimSpace(g.GatewayGroupID)
	return nil
}

// EffectiveMaxGrantTTLHours returns the effective JIT duration ceiling in hours.
func (g ResourceGroup) EffectiveMaxGrantTTLHours() int {
	if g.MaxGrantTTLHours <= 0 {
		return DefaultJITMaxGrantTTLHours
	}
	return g.MaxGrantTTLHours
}

// AccessTemplate is a reusable role blueprint that applies a bundle of resource and group grants in one transaction.
type AccessTemplate struct {
	ID              string           `json:"ID"`
	Name            string           `json:"Name"`
	Description     string           `json:",omitempty"`
	ResourceIDs     []string         `json:",omitempty"`
	GroupIDs        []string         `json:",omitempty"`
	DefaultTTLHours int              `json:",omitempty"`
	Condition       *AccessCondition `json:",omitempty"`
}

// NormalizeAndValidate canonicalizes fields and validates AccessTemplate constraints.
func (t *AccessTemplate) NormalizeAndValidate() error {
	t.ID = strings.TrimSpace(t.ID)
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" || utf8.RuneCountInString(t.Name) > 64 {
		return accesserr.ErrInvalidAccessTemplate.WithMessage("访问模板名称不能为空且不超过 64 个字符")
	}
	t.Description = strings.TrimSpace(t.Description)
	if utf8.RuneCountInString(t.Description) > 256 {
		return accesserr.ErrInvalidAccessTemplate.WithMessage("访问模板描述不能超过 256 个字符")
	}
	t.ResourceIDs = dedupeSortedStrings(t.ResourceIDs)
	t.GroupIDs = dedupeSortedStrings(t.GroupIDs)
	if len(t.ResourceIDs) == 0 && len(t.GroupIDs) == 0 {
		return accesserr.ErrInvalidAccessTemplate.WithMessage("访问模板至少需要包含一个资源或资源组")
	}
	if t.DefaultTTLHours < 0 || t.DefaultTTLHours > MaxTemplateTTLHours {
		return accesserr.ErrInvalidAccessTemplate.WithMessage(fmt.Sprintf("默认有效期须在 0–%d 小时之间", MaxTemplateTTLHours))
	}
	if t.Condition != nil {
		if err := t.Condition.NormalizeAndValidate(); err != nil {
			return err
		}
		if t.Condition.IsEmpty() {
			t.Condition = nil
		}
	}
	return nil
}

func normalizeTags(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		tag := strings.ToLower(strings.TrimSpace(item))
		if tag == "" {
			continue
		}
		if utf8.RuneCountInString(tag) > MaxTagLength {
			return nil, fmt.Errorf("单个标签长度不能超过 %d 个字符", MaxTagLength)
		}
		if !slices.Contains(out, tag) {
			out = append(out, tag)
		}
	}
	if len(out) > MaxTagsPerObject {
		return nil, fmt.Errorf("标签数量不能超过 %d 个", MaxTagsPerObject)
	}
	slices.Sort(out)
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func normalizeStringIDs(raw []string, limit int, label string) ([]string, error) {
	out := dedupeSortedStrings(raw)
	if len(out) > limit {
		return nil, fmt.Errorf("%s数量不能超过 %d 个", label, limit)
	}
	return out, nil
}

func dedupeSortedStrings(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" || slices.Contains(out, trimmed) {
			continue
		}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}
