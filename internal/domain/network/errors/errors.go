// Package errors defines structured domain errors for the network topology bounded context.
package errors

import sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"

// Network domain error codes.
const (
	CodeInvalidOpenVPNConfig   = "NETWORK_INVALID_OPENVPN_CONFIG"
	CodeInvalidWireGuardConfig = "NETWORK_INVALID_WIREGUARD_CONFIG"
	CodeInvalidSite            = "NETWORK_INVALID_SITE"
	CodeSiteNotFound           = "NETWORK_SITE_NOT_FOUND"
	CodeTopologyConflict       = "NETWORK_TOPOLOGY_CONFLICT"
	CodeInvalidMappingPort     = "NETWORK_INVALID_MAPPING_PORT"
	CodeMappingPortInUse       = "NETWORK_MAPPING_PORT_IN_USE"
	CodeConfigRevisionConflict = "NETWORK_CONFIG_REVISION_CONFLICT"
	CodeConfigPublishFailed    = "NETWORK_CONFIG_PUBLISH_FAILED"
	CodeForbidden              = "NETWORK_FORBIDDEN"
	CodeGatewayUnavailable     = "NETWORK_GATEWAY_UNAVAILABLE"
)

// Network sentinel domain errors.
var (
	ErrInvalidOpenVPNConfig   = sharederr.NewDomainError(sharederr.DomainNetwork, CodeInvalidOpenVPNConfig, sharederr.KindValidation, "OpenVPN 配置无效", nil)
	ErrInvalidWireGuardConfig = sharederr.NewDomainError(sharederr.DomainNetwork, CodeInvalidWireGuardConfig, sharederr.KindValidation, "WireGuard 配置无效", nil)
	ErrInvalidSite            = sharederr.NewDomainError(sharederr.DomainNetwork, CodeInvalidSite, sharederr.KindValidation, "无效节点", nil)
	ErrSiteNotFound           = sharederr.NewDomainError(sharederr.DomainNetwork, CodeSiteNotFound, sharederr.KindValidation, "节点不存在", nil)
	ErrTopologyConflict       = sharederr.NewDomainError(sharederr.DomainNetwork, CodeTopologyConflict, sharederr.KindValidation, "网络拓扑网段冲突", nil)
	ErrInvalidMappingPort     = sharederr.NewDomainError(sharederr.DomainNetwork, CodeInvalidMappingPort, sharederr.KindValidation, "映射节点 UDP 端口无效", nil)
	ErrMappingPortInUse       = sharederr.NewDomainError(sharederr.DomainNetwork, CodeMappingPortInUse, sharederr.KindConflict, "映射节点 UDP 端口已被占用", nil)
	ErrConfigRevisionConflict = sharederr.NewDomainError(sharederr.DomainNetwork, CodeConfigRevisionConflict, sharederr.KindConflict, "生效配置已变化或缺少预览，请重新预览", nil)
	ErrConfigPublishFailed    = sharederr.NewDomainError(sharederr.DomainNetwork, CodeConfigPublishFailed, sharederr.KindConflict, "VPN 配置发布失败", nil)
	ErrForbidden              = sharederr.NewDomainError(sharederr.DomainNetwork, CodeForbidden, sharederr.KindForbidden, "没有执行此操作的管理权限", nil)
	ErrGatewayUnavailable     = sharederr.NewDomainError(sharederr.DomainNetwork, CodeGatewayUnavailable, sharederr.KindUpstream, "读取网关生效配置失败", nil)
)
