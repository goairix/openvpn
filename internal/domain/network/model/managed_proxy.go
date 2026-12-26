package model

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
)

const (
	DefaultProxyHTTPListen   = "127.0.0.1:8088"
	DefaultProxySOCKS5Listen = "127.0.0.1:1080"
	DefaultProxyMaxConns     = 64
	DefaultProxyIdleSec      = 300
)

// ManagedProxyConfig controls the identity-aware HTTP CONNECT and SOCKS5 zero-trust proxy listeners.
type ManagedProxyConfig struct {
	HTTPEnabled          bool   `json:"HTTPEnabled"`
	HTTPListenAddr       string `json:"HTTPListenAddr"`
	SOCKS5Enabled        bool   `json:"SOCKS5Enabled"`
	SOCKS5ListenAddr     string `json:"SOCKS5ListenAddr"`
	AllowPersonalToken   bool   `json:"AllowPersonalToken"`
	AllowServiceToken    bool   `json:"AllowServiceToken"`
	MaxConnsPerUser      int    `json:"MaxConnsPerUser"`
	IdleTimeoutSec       int    `json:"IdleTimeoutSec"`
	DefaultExitProfileID string `json:"DefaultExitProfileID,omitempty"`
}

// NormalizeAndValidate validates ManagedProxyConfig addresses and safety caps.
func (c *ManagedProxyConfig) NormalizeAndValidate() error {
	c.HTTPListenAddr = strings.TrimSpace(c.HTTPListenAddr)
	if c.HTTPListenAddr == "" {
		c.HTTPListenAddr = DefaultProxyHTTPListen
	}
	c.SOCKS5ListenAddr = strings.TrimSpace(c.SOCKS5ListenAddr)
	if c.SOCKS5ListenAddr == "" {
		c.SOCKS5ListenAddr = DefaultProxySOCKS5Listen
	}
	if err := validateListenHostPort(c.HTTPListenAddr); err != nil {
		return sharederr.ErrValidation.WithMessage("HTTP 代理监听地址无效: " + err.Error())
	}
	if err := validateListenHostPort(c.SOCKS5ListenAddr); err != nil {
		return sharederr.ErrValidation.WithMessage("SOCKS5 代理监听地址无效: " + err.Error())
	}
	if c.HTTPEnabled && c.SOCKS5Enabled && strings.EqualFold(c.HTTPListenAddr, c.SOCKS5ListenAddr) {
		return sharederr.ErrValidation.WithMessage("HTTP 代理与 SOCKS5 代理不能使用相同的监听地址")
	}
	if c.MaxConnsPerUser <= 0 {
		c.MaxConnsPerUser = DefaultProxyMaxConns
	}
	if c.MaxConnsPerUser > 4096 {
		return sharederr.ErrValidation.WithMessage("单用户代理并发上限不能超过 4096")
	}
	if c.IdleTimeoutSec <= 0 {
		c.IdleTimeoutSec = DefaultProxyIdleSec
	}
	if c.IdleTimeoutSec < 10 || c.IdleTimeoutSec > 3600 {
		return sharederr.ErrValidation.WithMessage("代理空闲超时须在 10–3600 秒之间")
	}
	if (c.HTTPEnabled || c.SOCKS5Enabled) && !c.AllowPersonalToken && !c.AllowServiceToken {
		return sharederr.ErrValidation.WithMessage("启用托管代理时至少需允许一种令牌鉴权来源")
	}
	c.DefaultExitProfileID = strings.TrimSpace(c.DefaultExitProfileID)
	return nil
}

func validateListenHostPort(addr string) error {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("须为 host:port 格式")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("端口须在 1–65535 之间")
	}
	return nil
}

// PersonalProxyInfo is the sanitized self-service view returned by GET /api/me/proxy.
type PersonalProxyInfo struct {
	HTTPEnabled        bool   `json:"HTTPEnabled"`
	HTTPListenAddr     string `json:"HTTPListenAddr,omitempty"`
	SOCKS5Enabled      bool   `json:"SOCKS5Enabled"`
	SOCKS5ListenAddr   string `json:"SOCKS5ListenAddr,omitempty"`
	AllowPersonalToken bool   `json:"AllowPersonalToken"`
	MaxConnsPerUser    int    `json:"MaxConnsPerUser"`
	HasExitAccess      bool   `json:"HasExitAccess"`
}
