// Package api provides standardized HTTP JSON response and domain error mapping helpers.
package api

import (
	"encoding/json"
	stderrors "errors"
	"net/http"

	"github.com/goairix/openvpn/internal/domain"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
)

// WriteJSON encodes value as JSON with the given HTTP status code.
func WriteJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// WriteError maps structured DomainError values to their corresponding HTTP status code and writes
// the backward-compatible {"Error": "..."} payload.
func WriteError(w http.ResponseWriter, err error) {
	WriteErrorWithCode(w, "", err)
}

// WriteErrorWithCode maps err to an HTTP status code and includes an optional machine-readable Code field.
func WriteErrorWithCode(w http.ResponseWriter, code string, err error) {
	status := statusFromError(err)
	message := "内部错误"
	if err != nil {
		message = err.Error()
	}
	payload := map[string]string{"Error": message}
	if code != "" {
		payload["Code"] = code
	}
	WriteJSON(w, status, payload)
}

func statusFromError(err error) int {
	if err == nil {
		return http.StatusOK
	}
	if stderrors.Is(err, domain.ErrForbidden) {
		return http.StatusForbidden
	}
	var de *sharederr.DomainError
	if !stderrors.As(err, &de) {
		return http.StatusInternalServerError
	}
	switch de.Kind {
	case sharederr.KindValidation:
		return http.StatusBadRequest
	case sharederr.KindUnauthorized:
		return http.StatusUnauthorized
	case sharederr.KindForbidden:
		return http.StatusForbidden
	case sharederr.KindNotFound:
		return http.StatusNotFound
	case sharederr.KindConflict:
		return http.StatusConflict
	case sharederr.KindRateLimited:
		return http.StatusTooManyRequests
	case sharederr.KindUpstream:
		return http.StatusBadGateway
	case sharederr.KindUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}
