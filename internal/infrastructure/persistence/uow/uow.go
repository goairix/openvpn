// Package uow implements PolicyUnitOfWork and transaction context propagation over the SQL store.
package uow

import (
	"context"
	"errors"

	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

type stateCtxKey struct{}

// PolicyBuilder validates global state invariants and builds the desired policy snapshot for version.
type PolicyBuilder func(state *domain.State, version uint64) (domain.Snapshot, error)

// StateUpdater matches legacy application.Service.Update during the strangler-fig migration.
type StateUpdater interface {
	State(ctx context.Context) (domain.State, error)
	Update(ctx context.Context, actor, action string, mutate func(*domain.State) error) error
}

// StateFromContext returns the mutable in-transaction state snapshot bound to txCtx, if any.
func StateFromContext(txCtx context.Context) (*domain.State, bool) {
	state, ok := txCtx.Value(stateCtxKey{}).(*domain.State)
	return state, ok && state != nil
}

// PolicyCommitter implements shared/port.PolicyUnitOfWork over a domain.Repository or legacy StateUpdater.
type PolicyCommitter struct {
	repo    domain.Repository
	build   PolicyBuilder
	updater StateUpdater
}

var _ sharedport.PolicyUnitOfWork = (*PolicyCommitter)(nil)

// NewPolicyCommitter wraps a domain.Repository and snapshot builder as a PolicyUnitOfWork.
func NewPolicyCommitter(repo domain.Repository, build PolicyBuilder) *PolicyCommitter {
	return &PolicyCommitter{
		repo:  repo,
		build: build,
	}
}

// NewStateUpdaterCommitter wraps a legacy StateUpdater as a PolicyUnitOfWork for incremental migration.
func NewStateUpdaterCommitter(updater StateUpdater) *PolicyCommitter {
	return &PolicyCommitter{
		updater: updater,
	}
}

// ReadState reads the in-transaction state when called inside WithinPolicyTx, or queries persistent state otherwise.
func (c *PolicyCommitter) ReadState(ctx context.Context) (domain.State, error) {
	if state, ok := StateFromContext(ctx); ok {
		return *state, nil
	}
	if c.repo != nil {
		return c.repo.State(ctx)
	}
	if c.updater != nil {
		return c.updater.State(ctx)
	}
	return domain.State{}, errors.New("policy committer is not configured")
}

// WithinPolicyTx runs fn inside an atomic state + policy snapshot + audit commit.
// Nested calls reuse the enclosing transaction context and state snapshot without re-locking.
func (c *PolicyCommitter) WithinPolicyTx(
	ctx context.Context,
	actor string,
	action string,
	fn func(txCtx context.Context) error,
) error {
	if _, nested := StateFromContext(ctx); nested {
		return fn(ctx)
	}
	if c.repo != nil {
		return c.repo.Commit(ctx, actor, action, func(state *domain.State, version uint64) (domain.Snapshot, error) {
			txCtx := context.WithValue(ctx, stateCtxKey{}, state)
			if err := fn(txCtx); err != nil {
				return domain.Snapshot{}, err
			}
			if c.build == nil {
				return domain.Snapshot{Version: version}, nil
			}
			return c.build(state, version)
		})
	}
	if c.updater != nil {
		return c.updater.Update(ctx, actor, action, func(state *domain.State) error {
			txCtx := context.WithValue(ctx, stateCtxKey{}, state)
			return fn(txCtx)
		})
	}
	return errors.New("policy committer is not configured")
}
