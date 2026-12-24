// Package errors defines the structured domain error hierarchy shared across bounded contexts.
package errors

import (
	stderrors "errors"
	"fmt"
	"io"
	"strings"
)

// Kind categorizes domain failures so interface layers can map them to transport status codes
// without matching on localized error strings.
type Kind string

const (
	// KindValidation indicates malformed input or violated business invariants (HTTP 400).
	KindValidation Kind = "validation"
	// KindUnauthorized indicates missing, expired, or invalid authentication credentials (HTTP 401).
	KindUnauthorized Kind = "unauthorized"
	// KindForbidden indicates an authenticated caller lacks permission for the requested action (HTTP 403).
	KindForbidden Kind = "forbidden"
	// KindNotFound indicates the requested aggregate or entity does not exist (HTTP 404).
	KindNotFound Kind = "not_found"
	// KindConflict indicates a state conflict, duplicate resource, or unconfigured prerequisite (HTTP 409).
	KindConflict Kind = "conflict"
	// KindRateLimited indicates the caller exceeded an authentication or request rate limit (HTTP 429).
	KindRateLimited Kind = "rate_limited"
	// KindUpstream indicates a downstream gateway, directory, or identity provider failure (HTTP 502).
	KindUpstream Kind = "upstream"
	// KindUnavailable indicates a required subsystem is temporarily unavailable (HTTP 503).
	KindUnavailable Kind = "unavailable"
	// KindInternal indicates an unexpected internal or persistence failure (HTTP 500).
	KindInternal Kind = "internal"
)

// DomainError is the immutable structured error value carried across domain, application, and interface layers.
type DomainError struct {
	// Domain identifies the owning bounded context (e.g. "common", "auth", "access").
	Domain string
	// Code uniquely identifies the failure semantics for programmatic matching.
	Code string
	// Kind classifies the failure for transport-level status mapping.
	Kind Kind
	// Message is the safe user-facing explanation returned to callers.
	Message string
	// Err holds the underlying cause in the error chain, if any.
	Err error
}

// NewDomainError creates a structured domain error with explicit metadata.
func NewDomainError(domain, code string, kind Kind, message string, err error) *DomainError {
	return &DomainError{
		Domain:  domain,
		Code:    code,
		Kind:    kind,
		Message: message,
		Err:     err,
	}
}

// Error returns the user-facing message.
func (e *DomainError) Error() string {
	return e.Message
}

// Unwrap exposes the underlying error for errors.Is and errors.As traversal.
func (e *DomainError) Unwrap() error {
	return e.Err
}

// Is matches another error when it is a *DomainError carrying the same Code.
func (e *DomainError) Is(target error) bool {
	var t *DomainError
	if !stderrors.As(target, &t) {
		return false
	}
	return e.Code == t.Code
}

// Wrap returns a new DomainError wrapping err without mutating the receiver sentinel.
func (e *DomainError) Wrap(err error) *DomainError {
	return &DomainError{
		Domain:  e.Domain,
		Code:    e.Code,
		Kind:    e.Kind,
		Message: e.Message,
		Err:     err,
	}
}

// WithMessage returns a new DomainError overriding the user-facing message without mutating the receiver.
func (e *DomainError) WithMessage(message string) *DomainError {
	return &DomainError{
		Domain:  e.Domain,
		Code:    e.Code,
		Kind:    e.Kind,
		Message: message,
		Err:     e.Err,
	}
}

// WithMessageWrap returns a new DomainError with both a custom user-facing message and wrapped cause.
func (e *DomainError) WithMessageWrap(message string, err error) *DomainError {
	return &DomainError{
		Domain:  e.Domain,
		Code:    e.Code,
		Kind:    e.Kind,
		Message: message,
		Err:     err,
	}
}

// Format implements fmt.Formatter to render concise messages or detailed error chains.
func (e *DomainError) Format(s fmt.State, verb rune) {
	switch verb {
	case 'v':
		if s.Flag('+') {
			_, _ = io.WriteString(s, e.formatVerbose())
			return
		}
		if e.Err != nil {
			_, _ = io.WriteString(s, e.Message)
			_, _ = io.WriteString(s, ": ")
			_, _ = io.WriteString(s, e.Err.Error())
			return
		}
		_, _ = io.WriteString(s, e.Message)
	case 's':
		_, _ = io.WriteString(s, e.Error())
	case 'q':
		_, _ = fmt.Fprintf(s, "%q", e.Error())
	}
}

func (e *DomainError) formatVerbose() string {
	var b strings.Builder
	fmt.Fprintf(
		&b,
		"DomainError{Domain: %q, Code: %q, Kind: %q, Message: %q",
		e.Domain,
		e.Code,
		e.Kind,
		e.Message,
	)
	if e.Err != nil {
		b.WriteString(", Err: ")
		var nested *DomainError
		if stderrors.As(e.Err, &nested) {
			b.WriteString(nested.formatVerbose())
		} else {
			fmt.Fprintf(&b, "%q", e.Err.Error())
		}
	}
	b.WriteString("}")
	return b.String()
}
