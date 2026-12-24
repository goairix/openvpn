// Package port defines cross-domain outbound ports implemented by the infrastructure layer.
package port

import "context"

// PolicyUnitOfWork executes a state mutation inside a single serialized database transaction,
// validating global VPN topology invariants and atomically persisting state, the next monotonic
// desired_policies snapshot, and the corresponding audit record on commit.
type PolicyUnitOfWork interface {
	WithinPolicyTx(ctx context.Context, actor, action string, fn func(txCtx context.Context) error) error
}

// TransactionManager executes an ACID transaction over runtime tables (e.g. sessions, MFA)
// without bumping desired_policies.version.
type TransactionManager interface {
	WithinTx(ctx context.Context, fn func(txCtx context.Context) error) error
}
