package admin

import (
	"net/http"

	"github.com/goairix/openvpn/internal/domain"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsservice "github.com/goairix/openvpn/internal/domain/observability/service"
	obsrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/observability"
)

// auditEntry is a read-only presentation kept as a transition alias until Stage 5 removes internal/admin.
type auditEntry struct {
	domain.Event
	ActorName string
	Operation string
	Target    string
	Detail    string
	Result    string
}

func auditEntries(events []domain.Event, state domain.State) []auditEntry {
	src := make([]obsmodel.AuditEvent, len(events))
	for i, ev := range events {
		src[i] = obsmodel.AuditEvent{
			At:     ev.At,
			Actor:  ev.Actor,
			Action: ev.Action,
		}
	}
	formatted := obsservice.NewAuditFormatter().Format(src, obsrepo.BuildCatalogFromState(state))
	out := make([]auditEntry, len(formatted))
	for i, item := range formatted {
		out[i] = auditEntry{
			Event: domain.Event{
				At:     item.At,
				Actor:  item.Actor,
				Action: item.Action,
			},
			ActorName: item.ActorName,
			Operation: item.Operation,
			Target:    item.Target,
			Detail:    item.Detail,
			Result:    item.Result,
		}
	}
	return out
}

func (a *app) readAudit(w http.ResponseWriter, r *http.Request) {
	a.auditHandler.Read(w, r)
}

func (a *app) exportAudit(w http.ResponseWriter, r *http.Request) {
	a.auditHandler.Export(w, r)
}
