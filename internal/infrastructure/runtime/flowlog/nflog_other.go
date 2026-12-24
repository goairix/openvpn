//go:build !linux

package flowlog

import "context"

// StartReader is a no-op on non-Linux hosts; Linux gateways read NFLOG via nflog_linux.go.
func StartReader(ctx context.Context, _ *Aggregator) {
	<-ctx.Done()
}
