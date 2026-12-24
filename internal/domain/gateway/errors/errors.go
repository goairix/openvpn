// Package errors defines structured domain errors for the gateway bounded context.
package errors

import sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"

// Gateway domain error codes.
const (
	CodePublishFailed       = "GATEWAY_PUBLISH_FAILED"
	CodeDiagnosticsDisabled = "GATEWAY_DIAGNOSTICS_UNAVAILABLE"
)

// Gateway sentinel domain errors.
var (
	ErrPublishFailed       = sharederr.NewDomainError(sharederr.DomainGateway, CodePublishFailed, sharederr.KindUpstream, "网关策略发布失败", nil)
	ErrDiagnosticsDisabled = sharederr.NewDomainError(sharederr.DomainGateway, CodeDiagnosticsDisabled, sharederr.KindUpstream, "网关诊断暂不可用", nil)
)
