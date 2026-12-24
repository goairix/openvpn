package model

import (
	"fmt"
	"regexp"
	"strings"

	iderr "github.com/goairix/openvpn/internal/domain/identity/errors"
)

var cloudSourceIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{2,48}$`)

// CloudDirectoryConfig stores one Feishu, WeCom, or DingTalk directory source configuration.
type CloudDirectoryConfig struct {
	ID                  string `json:"ID"`
	Provider            string `json:"Provider"` // "feishu", "wecom", "dingtalk"
	Name                string `json:"Name"`
	Enabled             bool   `json:"Enabled"`
	AppID               string `json:"AppID"`
	EncryptedAppSecret  string `json:"-"`
	BaseURL             string `json:"BaseURL,omitempty"`
	RootDepartmentID    string `json:"RootDepartmentID,omitempty"`
	SyncIntervalMinutes int    `json:"SyncIntervalMinutes"`
}

// Validate checks static fields on CloudDirectoryConfig.
func (c *CloudDirectoryConfig) Validate() error {
	c.Provider = strings.ToLower(strings.TrimSpace(c.Provider))
	if c.Provider != "feishu" && c.Provider != "wecom" && c.Provider != "dingtalk" {
		return iderr.ErrInvalidLDAPConfig.WithMessage(fmt.Sprintf("不支持的云目录类型 %q（仅支持 feishu、wecom、dingtalk）", c.Provider))
	}
	c.ID = strings.TrimSpace(c.ID)
	if c.ID == "" {
		c.ID = c.Provider
	}
	if !cloudSourceIDPattern.MatchString(c.ID) || c.ID == "local" || c.ID == "ldap" || c.ID == "scim" {
		return iderr.ErrInvalidLDAPConfig.WithMessage(fmt.Sprintf("云目录源 ID %q 无效或与保留名称冲突", c.ID))
	}
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		switch c.Provider {
		case "feishu":
			c.Name = "飞书企业目录"
		case "wecom":
			c.Name = "企业微信目录"
		default:
			c.Name = "钉钉企业目录"
		}
	}
	c.AppID = strings.TrimSpace(c.AppID)
	if c.AppID == "" {
		return iderr.ErrInvalidLDAPConfig.WithMessage("必须填写 AppID / CorpID / AppKey")
	}
	c.BaseURL = strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	c.RootDepartmentID = strings.TrimSpace(c.RootDepartmentID)
	if c.SyncIntervalMinutes < 0 || c.SyncIntervalMinutes > 1440 {
		return iderr.ErrInvalidLDAPConfig.WithMessage("同步周期须为 0（仅手动）或 5–1440 分钟")
	}
	if c.SyncIntervalMinutes > 0 && c.SyncIntervalMinutes < 5 {
		return iderr.ErrInvalidLDAPConfig.WithMessage("自动同步周期不能低于 5 分钟")
	}
	return nil
}

// CloudDirectoryView is the sanitized API view for one configured cloud directory source.
type CloudDirectoryView struct {
	ID                  string              `json:"ID"`
	Provider            string              `json:"Provider"`
	Name                string              `json:"Name"`
	Enabled             bool                `json:"Enabled"`
	AppID               string              `json:"AppID"`
	HasSecret           bool                `json:"HasSecret"`
	BaseURL             string              `json:"BaseURL,omitempty"`
	RootDepartmentID    string              `json:"RootDepartmentID,omitempty"`
	SyncIntervalMinutes int                 `json:"SyncIntervalMinutes"`
	SyncStatus          DirectorySyncStatus `json:"SyncStatus"`
}
