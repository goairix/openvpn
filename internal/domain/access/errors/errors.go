// Package errors defines structured domain errors for the access bounded context.
package errors

import sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"

// Access domain error codes.
const (
	CodeInvalidResource           = "ACCESS_INVALID_RESOURCE"
	CodeInvalidPortRule           = "ACCESS_INVALID_PORT_RULE"
	CodeInvalidSubjectKind        = "ACCESS_INVALID_SUBJECT_KIND"
	CodeDepartmentCycle           = "ACCESS_DEPARTMENT_CYCLE"
	CodeResourceNotFound          = "ACCESS_RESOURCE_NOT_FOUND"
	CodeSubjectNotFound           = "ACCESS_SUBJECT_NOT_FOUND"
	CodeSiteNotFound              = "ACCESS_SITE_NOT_FOUND"
	CodeTunnelResourceMismatch    = "ACCESS_TUNNEL_RESOURCE_MISMATCH"
	CodeInvalidGrantExpiry        = "ACCESS_INVALID_GRANT_EXPIRY"
	CodeInvalidTargetIP           = "ACCESS_INVALID_TARGET_IP"
	CodeInvalidSimulationProtocol = "ACCESS_INVALID_SIMULATION_PROTOCOL"
	CodeAccountNotFound           = "ACCESS_ACCOUNT_NOT_FOUND"
	CodeMappingOutOfRange         = "ACCESS_MAPPING_OUT_OF_RANGE"
	CodeUnknownProtocol           = "ACCESS_UNKNOWN_PROTOCOL"
)

// Access sentinel domain errors.
var (
	ErrInvalidResource           = sharederr.NewDomainError(sharederr.DomainAccess, CodeInvalidResource, sharederr.KindValidation, "请输入资源名称和有效 IPv4 地址或网段", nil)
	ErrInvalidPortRule           = sharederr.NewDomainError(sharederr.DomainAccess, CodeInvalidPortRule, sharederr.KindValidation, "端口规则无效，请使用 tcp:5432、tcp:8000-8080 或 udp:53 格式", nil)
	ErrInvalidSubjectKind        = sharederr.NewDomainError(sharederr.DomainAccess, CodeInvalidSubjectKind, sharederr.KindValidation, "无效的授权对象类型", nil)
	ErrDepartmentCycle           = sharederr.NewDomainError(sharederr.DomainAccess, CodeDepartmentCycle, sharederr.KindValidation, "部门层级缺失或存在循环引用", nil)
	ErrResourceNotFound          = sharederr.NewDomainError(sharederr.DomainAccess, CodeResourceNotFound, sharederr.KindValidation, "资源不存在", nil)
	ErrSubjectNotFound           = sharederr.NewDomainError(sharederr.DomainAccess, CodeSubjectNotFound, sharederr.KindValidation, "授权对象不存在", nil)
	ErrSiteNotFound              = sharederr.NewDomainError(sharederr.DomainAccess, CodeSiteNotFound, sharederr.KindValidation, "接入节点不存在", nil)
	ErrTunnelResourceMismatch    = sharederr.NewDomainError(sharederr.DomainAccess, CodeTunnelResourceMismatch, sharederr.KindValidation, "隧道资源地址必须为所选节点的固定 /32", nil)
	ErrInvalidGrantExpiry        = sharederr.NewDomainError(sharederr.DomainAccess, CodeInvalidGrantExpiry, sharederr.KindValidation, "授权有效期无效", nil)
	ErrInvalidTargetIP           = sharederr.NewDomainError(sharederr.DomainAccess, CodeInvalidTargetIP, sharederr.KindValidation, "请输入有效的 IPv4 目标地址", nil)
	ErrInvalidSimulationProtocol = sharederr.NewDomainError(sharederr.DomainAccess, CodeInvalidSimulationProtocol, sharederr.KindValidation, "不支持的协议类型", nil)
	ErrAccountNotFound           = sharederr.NewDomainError(sharederr.DomainAccess, CodeAccountNotFound, sharederr.KindValidation, "账号不存在", nil)
	ErrMappingOutOfRange         = sharederr.NewDomainError(sharederr.DomainAccess, CodeMappingOutOfRange, sharederr.KindValidation, "资源不属于节点映射范围", nil)
	ErrUnknownProtocol           = sharederr.NewDomainError(sharederr.DomainAccess, CodeUnknownProtocol, sharederr.KindValidation, "unknown VPN protocol", nil)
)
