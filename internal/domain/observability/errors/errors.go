// Package errors defines structured domain errors for the observability bounded context.
package errors

import sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"

// Observability domain error codes.
const (
	CodeInvalidTimeRange         = "OBSERVABILITY_INVALID_TIME_RANGE"
	CodeInvalidExportFormat      = "OBSERVABILITY_INVALID_EXPORT_FORMAT"
	CodeInvalidProtocol          = "OBSERVABILITY_INVALID_PROTOCOL"
	CodeTooManyWebhooks          = "OBSERVABILITY_TOO_MANY_WEBHOOKS"
	CodeDuplicateWebhookID       = "OBSERVABILITY_DUPLICATE_WEBHOOK_ID"
	CodeInvalidWebhookName       = "OBSERVABILITY_INVALID_WEBHOOK_NAME"
	CodeInvalidWebhookURL        = "OBSERVABILITY_INVALID_WEBHOOK_URL"
	CodeUnsupportedWebhookFormat = "OBSERVABILITY_UNSUPPORTED_WEBHOOK_FORMAT"
	CodeUnsupportedAlertEvent    = "OBSERVABILITY_UNSUPPORTED_ALERT_EVENT"
	CodeEmptyAlertEvents         = "OBSERVABILITY_EMPTY_ALERT_EVENTS"
	CodeEncryptionRequired       = "OBSERVABILITY_ENCRYPTION_REQUIRED"
	CodeWebhookSecretResetNeed   = "OBSERVABILITY_WEBHOOK_SECRET_RESET_REQUIRED"
	CodeAlertDeliveryFailed      = "OBSERVABILITY_ALERT_DELIVERY_FAILED"
)

// Observability sentinel domain errors.
var (
	ErrInvalidTimeRange         = sharederr.NewDomainError(sharederr.DomainObservability, CodeInvalidTimeRange, sharederr.KindValidation, "时间范围参数无效", nil)
	ErrInvalidExportFormat      = sharederr.NewDomainError(sharederr.DomainObservability, CodeInvalidExportFormat, sharederr.KindValidation, "仅支持导出 csv 或 json 格式", nil)
	ErrInvalidProtocol          = sharederr.NewDomainError(sharederr.DomainObservability, CodeInvalidProtocol, sharederr.KindValidation, "不支持的协议筛选条件", nil)
	ErrTooManyWebhooks          = sharederr.NewDomainError(sharederr.DomainObservability, CodeTooManyWebhooks, sharederr.KindValidation, "最多支持配置 16 个 Webhook 告警目标", nil)
	ErrDuplicateWebhookID       = sharederr.NewDomainError(sharederr.DomainObservability, CodeDuplicateWebhookID, sharederr.KindValidation, "告警目标 ID 重复", nil)
	ErrInvalidWebhookName       = sharederr.NewDomainError(sharederr.DomainObservability, CodeInvalidWebhookName, sharederr.KindValidation, "请填写 1–80 字符的告警目标名称", nil)
	ErrInvalidWebhookURL        = sharederr.NewDomainError(sharederr.DomainObservability, CodeInvalidWebhookURL, sharederr.KindValidation, "告警目标 URL 无效", nil)
	ErrUnsupportedWebhookFormat = sharederr.NewDomainError(sharederr.DomainObservability, CodeUnsupportedWebhookFormat, sharederr.KindValidation, "不支持的 Webhook 格式", nil)
	ErrUnsupportedAlertEvent    = sharederr.NewDomainError(sharederr.DomainObservability, CodeUnsupportedAlertEvent, sharederr.KindValidation, "不支持的告警事件", nil)
	ErrEmptyAlertEvents         = sharederr.NewDomainError(sharederr.DomainObservability, CodeEmptyAlertEvents, sharederr.KindValidation, "告警目标至少需要订阅一个事件", nil)
	ErrEncryptionRequired       = sharederr.NewDomainError(sharederr.DomainObservability, CodeEncryptionRequired, sharederr.KindConflict, "保存 Webhook 签名密钥前必须先配置静态加密主密钥（-encryption-key-file）", nil)
	ErrWebhookSecretResetNeed   = sharederr.NewDomainError(sharederr.DomainObservability, CodeWebhookSecretResetNeed, sharederr.KindValidation, "修改告警目标的 URL 时请重新填写或清空签名密钥", nil)
	ErrAlertDeliveryFailed      = sharederr.NewDomainError(sharederr.DomainObservability, CodeAlertDeliveryFailed, sharederr.KindUpstream, "测试告警发送失败", nil)
)
