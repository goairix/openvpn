package api

import (
	"encoding/json"
	stderrors "errors"
	"net/http"
	"net/http/httptest"
	"testing"

	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
)

func TestWriteErrorStatusMapping(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantError  string
		wantCode   string
	}{
		{"validation", sharederr.ErrValidation.WithMessage("参数无效"), http.StatusBadRequest, "参数无效", ""},
		{"unauthorized", sharederr.ErrUnauthorized, http.StatusUnauthorized, "请先登录", ""},
		{"forbidden", sharederr.ErrForbidden, http.StatusForbidden, "没有执行此操作的管理权限", ""},
		{"not_found", sharederr.ErrNotFound.WithMessage("设备不存在"), http.StatusNotFound, "设备不存在", ""},
		{"conflict", sharederr.ErrConflict.WithMessage("正在同步"), http.StatusConflict, "正在同步", ""},
		{"rate_limited", sharederr.ErrRateLimited, http.StatusTooManyRequests, "操作过于频繁，请稍后重试", ""},
		{"upstream", sharederr.ErrUpstream.WithMessage("目录不可达"), http.StatusBadGateway, "目录不可达", ""},
		{"internal", sharederr.ErrInternal, http.StatusInternalServerError, "系统内部错误", ""},
		{"plain_error_defaults_500", stderrors.New("boom"), http.StatusInternalServerError, "boom", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			WriteError(rec, tc.err)
			if rec.Code != tc.wantStatus {
				t.Fatalf("got status %d, want %d", rec.Code, tc.wantStatus)
			}
			var payload map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if payload["Error"] != tc.wantError {
				t.Fatalf("got Error %q, want %q", payload["Error"], tc.wantError)
			}
		})
	}
}

func TestWriteErrorWithCode(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteErrorWithCode(rec, "MFA_REQUIRED", sharederr.ErrForbidden.WithMessage("请先启用双因素认证"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("got status %d, want 403", rec.Code)
	}
	var payload map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if payload["Error"] != "请先启用双因素认证" || payload["Code"] != "MFA_REQUIRED" {
		t.Fatalf("unexpected payload %+v", payload)
	}
}
