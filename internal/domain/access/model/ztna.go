package model

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
)

var (
	ztnaSlugPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	ztnaHostLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ZTNAApp registers an internal HTTP/HTTPS or WebSocket application exposed via /ztna/<ID>/...
// or an optional dedicated PublicHost subdomain without requiring a VPN client,
// reusing the linked Resource's grants, conditions, and Step-Up policy.
type ZTNAApp struct {
	ID                    string `json:"ID"`
	Name                  string `json:"Name"`
	ResourceID            string `json:"ResourceID"`
	UpstreamURL           string `json:"UpstreamURL"`
	PublicHost            string `json:"PublicHost,omitempty"`
	AllowWebSocket        bool   `json:"AllowWebSocket"`
	InsecureSkipVerify    bool   `json:"InsecureSkipVerify"`
	StripPrefix           bool   `json:"StripPrefix"`
	DisableSubpathRewrite bool   `json:"DisableSubpathRewrite,omitempty"`
	InjectIdentityHeaders bool   `json:"InjectIdentityHeaders"`
	Enabled               bool   `json:"Enabled"`
	Description           string `json:"Description,omitempty"`
}

// PersonalZTNAApp is the sanitized application launch card returned by GET /api/me/ztna/apps (never exposes UpstreamURL).
type PersonalZTNAApp struct {
	ID             string `json:"ID"`
	Name           string `json:"Name"`
	ResourceID     string `json:"ResourceID"`
	ResourceName   string `json:"ResourceName,omitempty"`
	LaunchPath     string `json:"LaunchPath"`
	PublicHost     string `json:"PublicHost,omitempty"`
	AllowWebSocket bool   `json:"AllowWebSocket"`
	StepUpRequired bool   `json:"StepUpRequired"`
	StepUpActive   bool   `json:"StepUpActive"`
	Description    string `json:"Description,omitempty"`
}

// NormalizeAndValidate validates ZTNAApp fields and rejects unsafe upstream schemes or metadata/loopback targets.
func (a *ZTNAApp) NormalizeAndValidate() error {
	a.ID = strings.ToLower(strings.TrimSpace(a.ID))
	a.Name = strings.TrimSpace(a.Name)
	a.ResourceID = strings.TrimSpace(a.ResourceID)
	a.UpstreamURL = strings.TrimSpace(a.UpstreamURL)
	a.PublicHost = NormalizeZTNAPublicHost(a.PublicHost)
	a.Description = strings.TrimSpace(a.Description)
	if a.ID != "" && !ztnaSlugPattern.MatchString(a.ID) {
		return sharederr.ErrValidation.WithMessage("ZTNA 应用 ID 仅支持小写字母、数字、横线与下划线（最长 64 字符）")
	}
	if a.Name == "" || len(a.Name) > 80 {
		return sharederr.ErrValidation.WithMessage("ZTNA 应用名称不能为空且不超过 80 字符")
	}
	if a.ResourceID == "" {
		return sharederr.ErrValidation.WithMessage("ZTNA 应用必须绑定一个受管资源以继承零信任授权")
	}
	if a.PublicHost != "" {
		if err := validateZTNAPublicHost(a.PublicHost); err != nil {
			return err
		}
	}
	u, err := url.Parse(a.UpstreamURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return sharederr.ErrValidation.WithMessage("后端地址必须为合法的 http:// 或 https:// URL")
	}
	if u.User != nil {
		return sharederr.ErrValidation.WithMessage("后端地址不得包含内嵌用户名或密码")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return sharederr.ErrValidation.WithMessage("后端地址禁止指向本机回环地址")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !IsSafeZTNAUpstreamIP(ip) {
			return sharederr.ErrValidation.WithMessage(fmt.Sprintf("后端 IP %s 属于受禁用的环回、链路本地或元数据地址", ip))
		}
	}
	if len(a.Description) > 256 {
		a.Description = a.Description[:256]
	}
	return nil
}

// NormalizeZTNAPublicHost canonicalizes an optional ZTNA public hostname.
func NormalizeZTNAPublicHost(raw string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
}

func validateZTNAPublicHost(host string) error {
	if len(host) > 253 || strings.ContainsAny(host, ":/\\ \t\r\n*?") {
		return sharederr.ErrValidation.WithMessage("独立子域名仅填写纯域名（如 pve.vpn.example.com），不要包含协议、端口、路径或通配符")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return sharederr.ErrValidation.WithMessage("独立子域名不能使用 localhost")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return sharederr.ErrValidation.WithMessage("独立子域名必须为域名，不能为 IP 地址")
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return sharederr.ErrValidation.WithMessage("独立子域名需为完整域名（如 pve.vpn.example.com）")
	}
	for _, label := range labels {
		if !ztnaHostLabelPattern.MatchString(label) {
			return sharederr.ErrValidation.WithMessage("独立子域名格式无效，仅支持小写字母、数字和横线")
		}
	}
	return nil
}

// IsSafeZTNAUpstreamIP reports whether ip is safe for internal ZTNA proxying (allows RFC 1918/ULA, blocks loopback/link-local/metadata/multicast).
func IsSafeZTNAUpstreamIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	return true
}
