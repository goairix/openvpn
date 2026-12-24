package command

import accessmodel "github.com/goairix/openvpn/internal/domain/access/model"

// SubmitAccessRequestCommand submits a user's JIT temporary access request.
type SubmitAccessRequestCommand struct {
	TargetKind      accessmodel.TargetKind
	TargetID        string
	DurationMinutes int
	Reason          string
}

// DecideAccessRequestCommand approves or rejects a pending JIT access request.
type DecideAccessRequestCommand struct {
	RequestID               string
	Approve                 bool
	Comment                 string
	OverrideDurationMinutes *int
}
