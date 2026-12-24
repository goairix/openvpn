// Package errors defines structured domain errors for the identity bounded context.
package errors

import sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"

// Identity domain error codes.
const (
	CodeForbidden                = "IDENTITY_FORBIDDEN"
	CodeLastSuperAdmin           = "IDENTITY_LAST_SUPER_ADMIN"
	CodeAccountNotFound          = "IDENTITY_ACCOUNT_NOT_FOUND"
	CodeAccountExists            = "IDENTITY_ACCOUNT_EXISTS"
	CodeInvalidAccount           = "IDENTITY_INVALID_ACCOUNT"
	CodeInvalidPassword          = "IDENTITY_INVALID_PASSWORD"
	CodeInvalidCredentials       = "IDENTITY_INVALID_CREDENTIALS"
	CodeCurrentPasswordWrong     = "IDENTITY_CURRENT_PASSWORD_WRONG"
	CodeInvalidModule            = "IDENTITY_INVALID_MODULE"
	CodeInvalidRoleChange        = "IDENTITY_INVALID_ROLE_CHANGE"
	CodeSourceDisabled           = "IDENTITY_SOURCE_DISABLED"
	CodeDeviceRevoking           = "IDENTITY_DEVICE_REVOKING"
	CodeLDAPUnconfigured         = "IDENTITY_LDAP_UNCONFIGURED"
	CodeSyncInProgress           = "IDENTITY_SYNC_IN_PROGRESS"
	CodeInvalidLDAPConfig        = "IDENTITY_INVALID_LDAP_CONFIG"
	CodeDirectoryUpstream        = "IDENTITY_DIRECTORY_UPSTREAM"
	CodeDirectoryVisibilityError = "IDENTITY_DIRECTORY_VISIBILITY_ERROR"
)

// Identity sentinel domain errors.
var (
	ErrForbidden            = sharederr.NewDomainError(sharederr.DomainIdentity, CodeForbidden, sharederr.KindForbidden, "没有执行此操作的管理权限", nil)
	ErrLastSuperAdmin       = sharederr.NewDomainError(sharederr.DomainIdentity, CodeLastSuperAdmin, sharederr.KindValidation, "至少保留一个已启用的本地超级管理员", nil)
	ErrAccountNotFound      = sharederr.NewDomainError(sharederr.DomainIdentity, CodeAccountNotFound, sharederr.KindValidation, "账号不存在", nil)
	ErrAccountExists        = sharederr.NewDomainError(sharederr.DomainIdentity, CodeAccountExists, sharederr.KindValidation, "本地账号已存在", nil)
	ErrInvalidAccount       = sharederr.NewDomainError(sharederr.DomainIdentity, CodeInvalidAccount, sharederr.KindValidation, "账号名或显示名称无效", nil)
	ErrInvalidPassword      = sharederr.NewDomainError(sharederr.DomainIdentity, CodeInvalidPassword, sharederr.KindValidation, "密码不符合要求", nil)
	ErrInvalidCredentials   = sharederr.NewDomainError(sharederr.DomainIdentity, CodeInvalidCredentials, sharederr.KindUnauthorized, "账号或密码错误", nil)
	ErrCurrentPasswordWrong = sharederr.NewDomainError(sharederr.DomainIdentity, CodeCurrentPasswordWrong, sharederr.KindValidation, "当前密码错误", nil)
	ErrInvalidModule        = sharederr.NewDomainError(sharederr.DomainIdentity, CodeInvalidModule, sharederr.KindValidation, "未知的管理模块", nil)
	ErrInvalidRoleChange    = sharederr.NewDomainError(sharederr.DomainIdentity, CodeInvalidRoleChange, sharederr.KindValidation, "角色修改无效", nil)
	ErrSourceDisabled       = sharederr.NewDomainError(sharederr.DomainIdentity, CodeSourceDisabled, sharederr.KindValidation, "目录账号已停用", nil)
	ErrDeviceRevoking       = sharederr.NewDomainError(sharederr.DomainIdentity, CodeDeviceRevoking, sharederr.KindValidation, "旧凭证正在吊销，请稍后重试", nil)
	ErrLDAPUnconfigured     = sharederr.NewDomainError(sharederr.DomainIdentity, CodeLDAPUnconfigured, sharederr.KindConflict, "未配置企业目录", nil)
	ErrSyncInProgress       = sharederr.NewDomainError(sharederr.DomainIdentity, CodeSyncInProgress, sharederr.KindConflict, "目录同步正在进行中，请稍候", nil)
	ErrInvalidLDAPConfig    = sharederr.NewDomainError(sharederr.DomainIdentity, CodeInvalidLDAPConfig, sharederr.KindValidation, "LDAP 配置无效", nil)
	ErrDirectoryUpstream    = sharederr.NewDomainError(sharederr.DomainIdentity, CodeDirectoryUpstream, sharederr.KindUpstream, "企业目录连接或同步失败", nil)
	ErrDirectoryVisibility  = sharederr.NewDomainError(sharederr.DomainIdentity, CodeDirectoryVisibilityError, sharederr.KindUpstream, "目录组织可见范围异常", nil)
)
