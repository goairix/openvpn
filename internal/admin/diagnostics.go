package admin

import (
	"errors"
	"net/http"
)

func (a *app) gatewayDiagnostics(w http.ResponseWriter, r *http.Request) {
	if a.options.Diagnostics == nil {
		fail(w, http.StatusServiceUnavailable, errors.New("网关诊断暂不可用"))
		return
	}
	diag, err := a.options.Diagnostics(r.Context())
	if err != nil {
		fail(w, http.StatusServiceUnavailable, errors.New("无法读取网关运行态诊断"))
		return
	}
	write(w, http.StatusOK, diag)
}
