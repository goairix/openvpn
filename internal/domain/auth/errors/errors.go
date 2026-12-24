// Package errors defines structured domain errors for the auth bounded context.
package errors

import sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"

// Auth domain error codes.
const (
	CodeRateLimited          = "AUTH_RATE_LIMITED"
	CodeMFAUnavailable       = "AUTH_MFA_UNAVAILABLE"
	CodeMFAChallengeExpired  = "AUTH_MFA_CHALLENGE_EXPIRED"
	CodeMFAAlreadyEnabled    = "AUTH_MFA_ALREADY_ENABLED"
	CodeMFANotEnabled        = "AUTH_MFA_NOT_ENABLED"
	CodeMFAPendingExpired    = "AUTH_MFA_PENDING_EXPIRED"
	CodeInvalidCode          = "AUTH_INVALID_CODE"
	CodeCodeReused           = "AUTH_CODE_REUSED"
	CodeEncryptionRequired   = "AUTH_ENCRYPTION_REQUIRED"
	CodeAdminMFAPolicyLocked = "AUTH_ADMIN_MFA_POLICY_LOCKED"
	CodeSelfMFARequired      = "AUTH_SELF_MFA_REQUIRED"
	CodeInvalidMaxDevices    = "AUTH_INVALID_MAX_DEVICES"
	CodeInvalidOIDCConfig    = "AUTH_INVALID_OIDC_CONFIG"
	CodeOIDCSecretResetNeed  = "AUTH_OIDC_SECRET_RESET_REQUIRED"
	CodeOIDCDiscoveryFailed  = "AUTH_OIDC_DISCOVERY_FAILED"
	CodeUnknownRealm         = "AUTH_UNKNOWN_REALM"
	CodeAccountNotFound      = "AUTH_ACCOUNT_NOT_FOUND"
	CodeAccountDisabled      = "AUTH_ACCOUNT_DISABLED"
	CodeMFAEnrollmentReq     = "MFA_ENROLLMENT_REQUIRED"
	CodeInvalidStepUpPolicy  = "AUTH_INVALID_STEPUP_POLICY"
)

// Auth sentinel domain errors.
var (
	ErrRateLimited          = sharederr.NewDomainError(sharederr.DomainAuth, CodeRateLimited, sharederr.KindRateLimited, "验证尝试过于频繁，请稍后重试", nil)
	ErrMFAUnavailable       = sharederr.NewDomainError(sharederr.DomainAuth, CodeMFAUnavailable, sharederr.KindConflict, "MFA 服务不可用", nil)
	ErrMFAChallengeExpired  = sharederr.NewDomainError(sharederr.DomainAuth, CodeMFAChallengeExpired, sharederr.KindUnauthorized, "两步验证会话已过期，请重新登录", nil)
	ErrMFAAlreadyEnabled    = sharederr.NewDomainError(sharederr.DomainAuth, CodeMFAAlreadyEnabled, sharederr.KindConflict, "当前账号已启用 2FA，如需更换请先关闭后再重新绑定", nil)
	ErrMFANotEnabled        = sharederr.NewDomainError(sharederr.DomainAuth, CodeMFANotEnabled, sharederr.KindValidation, "当前账号尚未启用 2FA", nil)
	ErrMFAPendingExpired    = sharederr.NewDomainError(sharederr.DomainAuth, CodeMFAPendingExpired, sharederr.KindValidation, "2FA 绑定已过期，请重新生成二维码", nil)
	ErrInvalidCode          = sharederr.NewDomainError(sharederr.DomainAuth, CodeInvalidCode, sharederr.KindValidation, "动态验证码或恢复码错误", nil)
	ErrCodeReused           = sharederr.NewDomainError(sharederr.DomainAuth, CodeCodeReused, sharederr.KindValidation, "动态验证码已使用，请等待下一周期", nil)
	ErrEncryptionRequired   = sharederr.NewDomainError(sharederr.DomainAuth, CodeEncryptionRequired, sharederr.KindConflict, "未配置静态加密主密钥", nil)
	ErrAdminMFAPolicyLocked = sharederr.NewDomainError(sharederr.DomainAuth, CodeAdminMFAPolicyLocked, sharederr.KindForbidden, "系统已开启「强制管理员启用 2FA」策略，无法自行关闭", nil)
	ErrSelfMFARequired      = sharederr.NewDomainError(sharederr.DomainAuth, CodeSelfMFARequired, sharederr.KindValidation, "请先为当前超级管理员绑定 2FA，再开启强制策略", nil)
	ErrInvalidMaxDevices    = sharederr.NewDomainError(sharederr.DomainAuth, CodeInvalidMaxDevices, sharederr.KindValidation, "每协议最大设备数须在 1–10 之间", nil)
	ErrInvalidOIDCConfig    = sharederr.NewDomainError(sharederr.DomainAuth, CodeInvalidOIDCConfig, sharederr.KindValidation, "OIDC 配置无效", nil)
	ErrOIDCSecretResetNeed  = sharederr.NewDomainError(sharederr.DomainAuth, CodeOIDCSecretResetNeed, sharederr.KindValidation, "修改 OIDC IssuerURL 或 ClientID 时请重新填写 ClientSecret", nil)
	ErrOIDCDiscoveryFailed  = sharederr.NewDomainError(sharederr.DomainAuth, CodeOIDCDiscoveryFailed, sharederr.KindUpstream, "OIDC 发现文档获取失败", nil)
	ErrUnknownRealm         = sharederr.NewDomainError(sharederr.DomainAuth, CodeUnknownRealm, sharederr.KindValidation, "未知的登录端", nil)
	ErrAccountNotFound      = sharederr.NewDomainError(sharederr.DomainAuth, CodeAccountNotFound, sharederr.KindNotFound, "账号不存在", nil)
	ErrAccountDisabled      = sharederr.NewDomainError(sharederr.DomainAuth, CodeAccountDisabled, sharederr.KindUnauthorized, "账号已停用", nil)
	ErrMFAEnrollmentReq     = sharederr.NewDomainError(sharederr.DomainAuth, CodeMFAEnrollmentReq, sharederr.KindForbidden, "请先绑定两步验证（2FA）后再激活数据面重认证", nil)
	ErrInvalidStepUpPolicy  = sharederr.NewDomainError(sharederr.DomainAuth, CodeInvalidStepUpPolicy, sharederr.KindValidation, "数据面重认证策略参数无效", nil)
)
