package observability

import (
	"testing"

	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
)

func TestParsePolicySummaryHandlesSuperAdminAndNonSuperAdminActiveView(t *testing.T) {
	// 1. SuperAdmin receives full gwmodel.PolicyStatus struct.
	psSuper := parsePolicySummary(map[string]any{
		"State":          "applied",
		"DesiredVersion": uint64(39),
		"Active": gwmodel.PolicyStatus{
			Version: 39,
		},
	})
	if psSuper == nil || psSuper.ActiveVersion != 39 || psSuper.DesiredVersion != 39 {
		t.Fatalf("superadmin summary mismatch: %+v", psSuper)
	}

	// 2. Ordinary admin / Service Account receives map[string]any{"Version": uint64}.
	psOrdinary := parsePolicySummary(map[string]any{
		"State":          "applied",
		"DesiredVersion": uint64(39),
		"Active": map[string]any{
			"Version": uint64(39),
		},
	})
	if psOrdinary == nil || psOrdinary.ActiveVersion != 39 || psOrdinary.DesiredVersion != 39 {
		t.Fatalf("ordinary/SA summary mismatch: %+v", psOrdinary)
	}
}
