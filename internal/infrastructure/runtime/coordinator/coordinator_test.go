package coordinator

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func testCoordinator(t *testing.T, dir string, fail *bool, blocked *bool) *Coordinator {
	t.Helper()
	return &Coordinator{dir: dir, barrier: func(_ context.Context, b bool) error { *blocked = b; return nil }, prepareVPN: func(context.Context, domain.Snapshot) (bool, error) { return false, nil }, completeVPN: func(context.Context) error { return nil }, verifyVPN: func(context.Context, domain.Snapshot) error { return nil }, applyWG: func(context.Context, *domain.WireGuardPolicy) error {
		if *fail {
			return errors.New("peer update failed")
		}
		return nil
	}, verifyWG: func(context.Context, *domain.WireGuardPolicy) error {
		if *fail {
			return errors.New("peer mismatch")
		}
		return nil
	}}
}
func TestWireGuardPublishStages(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	failed, blocked := true, false
	c := testCoordinator(t, dir, &failed, &blocked)
	if _, err := c.Prepare(ctx, domain.Snapshot{Version: 2}); err == nil || !blocked {
		t.Fatal("failed prepare opened traffic")
	}
	status, err := c.Status(ctx)
	if err != nil || !status.Pending {
		t.Fatal("failure reported ready", status, err)
	}
	failed = false
	c = testCoordinator(t, dir, &failed, &blocked)
	if _, err = c.Prepare(ctx, domain.Snapshot{Version: 1}); err == nil {
		t.Fatal("older retry accepted")
	}
	if _, err = c.Prepare(ctx, domain.Snapshot{Version: 2}); err != nil {
		t.Fatal(err)
	}
	status, err = c.Status(ctx)
	if err != nil || !status.Pending {
		t.Fatal("prepared before nft confirmed", status, err)
	}
	if err = c.Complete(ctx); err != nil || blocked {
		t.Fatal("completion", err)
	}
	status, err = c.Status(ctx)
	if err != nil || status.Pending || status.Version != 2 {
		t.Fatal("not confirmed", status, err)
	}
}
func TestWireGuardRecovery(t *testing.T) {
	ctx := context.Background()
	failed, blocked := false, false
	c := testCoordinator(t, t.TempDir(), &failed, &blocked)
	if _, err := c.Prepare(ctx, domain.Snapshot{Version: 2}); err != nil {
		t.Fatal(err)
	}
	failed = true
	if err := c.Complete(ctx); err == nil || !blocked {
		t.Fatal("failed readback released barrier")
	}
	failed = false
	if err := c.Complete(ctx); err != nil {
		t.Fatal(err)
	}
	failed = true
	status, err := c.Status(ctx)
	if err != nil || !status.Pending {
		t.Fatal("stale completion receipt trusted", status, err)
	}
}

func TestWireGuardPublicationWriteFailure(t *testing.T) {
	failed, blocked := false, false
	c := testCoordinator(t, t.TempDir(), &failed, &blocked)
	if err := os.Mkdir(filepath.Join(c.dir, "publication.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Prepare(context.Background(), domain.Snapshot{Version: 2}); err == nil {
		t.Fatal("unreadable journal accepted")
	}
	if err := os.Remove(filepath.Join(c.dir, "publication.json")); err != nil {
		t.Fatal(err)
	}
	c.barrier = func(_ context.Context, on bool) error {
		blocked = on
		if on {
			return os.Mkdir(filepath.Join(c.dir, "publication.json"), 0700)
		}
		return nil
	}
	if _, err := c.Prepare(context.Background(), domain.Snapshot{Version: 2}); err == nil || !blocked {
		t.Fatal("persistence failure opened forwarding")
	}
}
