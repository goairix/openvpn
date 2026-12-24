// Package errors defines structured domain errors for the credential bounded context.
package errors

import sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"

// Credential domain error codes.
const (
	CodeDeviceNotFound      = "CREDENTIAL_DEVICE_NOT_FOUND"
	CodeDeviceLimitReached  = "CREDENTIAL_DEVICE_LIMIT_REACHED"
	CodeInvalidDeviceName   = "CREDENTIAL_INVALID_DEVICE_NAME"
	CodeInvalidProtocol     = "CREDENTIAL_INVALID_PROTOCOL"
	CodeGatewayUnconfigured = "CREDENTIAL_GATEWAY_UNCONFIGURED"
	CodeTunnelPoolExhausted = "CREDENTIAL_TUNNEL_POOL_EXHAUSTED"
	CodeCredentialConflict  = "CREDENTIAL_CONFLICT"
	CodeForbidden           = "CREDENTIAL_FORBIDDEN"
)

// Credential sentinel domain errors.
var (
	ErrDeviceNotFound      = sharederr.NewDomainError(sharederr.DomainCredential, CodeDeviceNotFound, sharederr.KindNotFound, "设备不存在或已吊销", nil)
	ErrDeviceLimitReached  = sharederr.NewDomainError(sharederr.DomainCredential, CodeDeviceLimitReached, sharederr.KindConflict, "设备数量已达上限，请先吊销旧设备", nil)
	ErrInvalidDeviceName   = sharederr.NewDomainError(sharederr.DomainCredential, CodeInvalidDeviceName, sharederr.KindValidation, "设备名称须为 1–40 个字符，且不含换行符", nil)
	ErrInvalidProtocol     = sharederr.NewDomainError(sharederr.DomainCredential, CodeInvalidProtocol, sharederr.KindValidation, "未知 VPN 协议", nil)
	ErrGatewayUnconfigured = sharederr.NewDomainError(sharederr.DomainCredential, CodeGatewayUnconfigured, sharederr.KindConflict, "网关凭证服务未配置", nil)
	ErrTunnelPoolExhausted = sharederr.NewDomainError(sharederr.DomainCredential, CodeTunnelPoolExhausted, sharederr.KindConflict, "隧道地址池已无可用地址", nil)
	ErrCredentialConflict  = sharederr.NewDomainError(sharederr.DomainCredential, CodeCredentialConflict, sharederr.KindConflict, "凭证操作失败", nil)
	ErrForbidden           = sharederr.NewDomainError(sharederr.DomainCredential, CodeForbidden, sharederr.KindForbidden, "没有执行此操作的管理权限", nil)
)
