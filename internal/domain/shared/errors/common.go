package errors

// Bounded context names used to tag structured domain errors.
const (
	DomainCommon        = "common"
	DomainIdentity      = "identity"
	DomainAuth          = "auth"
	DomainNetwork       = "network"
	DomainAccess        = "access"
	DomainCredential    = "credential"
	DomainGateway       = "gateway"
	DomainObservability = "observability"
)

// Common cross-domain error codes.
const (
	CodeValidation   = "COMMON_VALIDATION_ERROR"
	CodeUnauthorized = "COMMON_UNAUTHORIZED"
	CodeForbidden    = "COMMON_FORBIDDEN"
	CodeNotFound     = "COMMON_NOT_FOUND"
	CodeConflict     = "COMMON_CONFLICT"
	CodeRateLimited  = "COMMON_RATE_LIMITED"
	CodeUpstream     = "COMMON_UPSTREAM_ERROR"
	CodeUnavailable  = "COMMON_SERVICE_UNAVAILABLE"
	CodeInternal     = "COMMON_INTERNAL_ERROR"
)

// Common sentinel errors shared across bounded contexts. Always use Wrap/WithMessage when
// attaching per-call context so package-level sentinels stay immutable.
var (
	ErrValidation   = NewDomainError(DomainCommon, CodeValidation, KindValidation, "请求参数无效", nil)
	ErrUnauthorized = NewDomainError(DomainCommon, CodeUnauthorized, KindUnauthorized, "请先登录", nil)
	ErrForbidden    = NewDomainError(DomainCommon, CodeForbidden, KindForbidden, "没有执行此操作的管理权限", nil)
	ErrNotFound     = NewDomainError(DomainCommon, CodeNotFound, KindNotFound, "资源不存在", nil)
	ErrConflict     = NewDomainError(DomainCommon, CodeConflict, KindConflict, "当前状态冲突，请稍后重试", nil)
	ErrRateLimited  = NewDomainError(DomainCommon, CodeRateLimited, KindRateLimited, "操作过于频繁，请稍后重试", nil)
	ErrUpstream     = NewDomainError(DomainCommon, CodeUpstream, KindUpstream, "外部服务调用失败", nil)
	ErrUnavailable  = NewDomainError(DomainCommon, CodeUnavailable, KindUnavailable, "服务暂不可用", nil)
	ErrInternal     = NewDomainError(DomainCommon, CodeInternal, KindInternal, "系统内部错误", nil)
)
