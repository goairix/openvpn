package admin

import (
	"context"
	"net/http"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	"github.com/goairix/openvpn/internal/notify"
)

func (a *app) readAlerts(w http.ResponseWriter, r *http.Request) {
	a.alertHandler.Read(w, r)
}

func (a *app) saveAlerts(w http.ResponseWriter, r *http.Request) {
	a.alertHandler.Save(w, r, principal(r).ID)
}

func (a *app) testAlert(w http.ResponseWriter, r *http.Request) {
	a.alertHandler.Test(w, r)
}

func (a *app) emitAlert(ctx context.Context, msg notify.Message) {
	if a.alertService == nil {
		return
	}
	a.alertService.Emit(ctx, obsmodel.AlertMessage{
		Event:       obsmodel.AlertEvent(msg.Event),
		Title:       msg.Title,
		Body:        msg.Body,
		Fingerprint: msg.Fingerprint,
		At:          msg.At,
	})
}

func (a *app) observeGatewayHealth(ctx context.Context, healthy bool, errDetail string) {
	if a.alertService == nil {
		return
	}
	a.alertService.ObserveGatewayHealth(ctx, healthy, errDetail)
}
