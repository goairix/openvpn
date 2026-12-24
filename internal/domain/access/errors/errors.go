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
	CodeInvalidTargetKind         = "ACCESS_INVALID_TARGET_KIND"
	CodeInvalidResourceMeta       = "ACCESS_INVALID_RESOURCE_META"
	CodeInvalidResourceGroup      = "ACCESS_INVALID_RESOURCE_GROUP"
	CodeResourceGroupNotFound     = "ACCESS_RESOURCE_GROUP_NOT_FOUND"
	CodeDuplicateResourceGroup    = "ACCESS_DUPLICATE_RESOURCE_GROUP"
	CodeInvalidAccessTemplate     = "ACCESS_INVALID_ACCESS_TEMPLATE"
	CodeAccessTemplateNotFound    = "ACCESS_ACCESS_TEMPLATE_NOT_FOUND"
	CodeDuplicateAccessTemplate   = "ACCESS_DUPLICATE_ACCESS_TEMPLATE"
	CodeInvalidCondition          = "ACCESS_INVALID_CONDITION"
	CodeInvalidGeoIP              = "ACCESS_INVALID_GEOIP"
	CodeInvalidAccessRequest      = "ACCESS_INVALID_REQUEST"
	CodeAccessRequestNotFound     = "ACCESS_REQUEST_NOT_FOUND"
	CodeAccessRequestConflict     = "ACCESS_REQUEST_CONFLICT"
	CodeSelfApprovalForbidden     = "ACCESS_SELF_APPROVAL_FORBIDDEN"
	CodeApprovalForbidden         = "ACCESS_APPROVAL_FORBIDDEN"
	CodeInvalidReview             = "ACCESS_INVALID_REVIEW"
	CodeReviewNotFound            = "ACCESS_REVIEW_NOT_FOUND"
	CodeReviewConflict            = "ACCESS_REVIEW_CONFLICT"
	CodeSelfReviewForbidden       = "ACCESS_SELF_REVIEW_FORBIDDEN"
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
	ErrInvalidTargetKind         = sharederr.NewDomainError(sharederr.DomainAccess, CodeInvalidTargetKind, sharederr.KindValidation, "无效的授权目标类型（仅支持 resource 或 group）", nil)
	ErrInvalidResourceMeta       = sharederr.NewDomainError(sharederr.DomainAccess, CodeInvalidResourceMeta, sharederr.KindValidation, "资源元数据无效", nil)
	ErrInvalidResourceGroup      = sharederr.NewDomainError(sharederr.DomainAccess, CodeInvalidResourceGroup, sharederr.KindValidation, "资源组配置无效", nil)
	ErrResourceGroupNotFound     = sharederr.NewDomainError(sharederr.DomainAccess, CodeResourceGroupNotFound, sharederr.KindNotFound, "资源组不存在", nil)
	ErrDuplicateResourceGroup    = sharederr.NewDomainError(sharederr.DomainAccess, CodeDuplicateResourceGroup, sharederr.KindConflict, "资源组名称已存在", nil)
	ErrInvalidAccessTemplate     = sharederr.NewDomainError(sharederr.DomainAccess, CodeInvalidAccessTemplate, sharederr.KindValidation, "访问模板配置无效", nil)
	ErrAccessTemplateNotFound    = sharederr.NewDomainError(sharederr.DomainAccess, CodeAccessTemplateNotFound, sharederr.KindNotFound, "访问模板不存在", nil)
	ErrDuplicateAccessTemplate   = sharederr.NewDomainError(sharederr.DomainAccess, CodeDuplicateAccessTemplate, sharederr.KindConflict, "访问模板名称已存在", nil)
	ErrInvalidCondition          = sharederr.NewDomainError(sharederr.DomainAccess, CodeInvalidCondition, sharederr.KindValidation, "条件访问规则无效", nil)
	ErrInvalidGeoIP              = sharederr.NewDomainError(sharederr.DomainAccess, CodeInvalidGeoIP, sharederr.KindValidation, "离线地域 IP 数据格式无效", nil)
	ErrInvalidAccessRequest      = sharederr.NewDomainError(sharederr.DomainAccess, CodeInvalidAccessRequest, sharederr.KindValidation, "权限申请参数无效", nil)
	ErrAccessRequestNotFound     = sharederr.NewDomainError(sharederr.DomainAccess, CodeAccessRequestNotFound, sharederr.KindNotFound, "权限申请单不存在", nil)
	ErrAccessRequestConflict     = sharederr.NewDomainError(sharederr.DomainAccess, CodeAccessRequestConflict, sharederr.KindConflict, "该申请单已被处理或存在重复待审批申请", nil)
	ErrSelfApprovalForbidden     = sharederr.NewDomainError(sharederr.DomainAccess, CodeSelfApprovalForbidden, sharederr.KindForbidden, "禁止审批本人提交的权限申请", nil)
	ErrApprovalForbidden         = sharederr.NewDomainError(sharederr.DomainAccess, CodeApprovalForbidden, sharederr.KindForbidden, "无权审批该资源的权限申请", nil)
	ErrInvalidReview             = sharederr.NewDomainError(sharederr.DomainAccess, CodeInvalidReview, sharederr.KindValidation, "权限复核参数无效", nil)
	ErrReviewNotFound            = sharederr.NewDomainError(sharederr.DomainAccess, CodeReviewNotFound, sharederr.KindNotFound, "复核活动或条目不存在", nil)
	ErrReviewConflict            = sharederr.NewDomainError(sharederr.DomainAccess, CodeReviewConflict, sharederr.KindConflict, "复核条目已处理或活动已结束", nil)
	ErrSelfReviewForbidden       = sharederr.NewDomainError(sharederr.DomainAccess, CodeSelfReviewForbidden, sharederr.KindForbidden, "禁止复核授予本人的直接权限", nil)
)
