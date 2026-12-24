package router_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestConfigRollbackFailureKeepsForwardingPaused(t *testing.T) {
	previous := domain.Config{Port: 1194}
	paused := false
	var ports []uint16
	a := New(Options{
		ConfigBarrier: func(_ context.Context, enabled bool) error { paused = enabled; return nil },
		PublishConfig: func(_ context.Context, config domain.Config) error {
			if !paused {
				t.Fatal("published configuration without pausing forwarding")
			}
			ports = append(ports, config.Port)
			return errors.New("listener failed")
		},
		ReadConfig:  func(context.Context) (*domain.Config, error) { return &previous, nil },
		ConfigReady: func(context.Context) error { return errors.New("listener unavailable") },
	})
	err := a.publishConfig(context.Background(), &previous, domain.Config{Port: 443}, "test")
	if !paused || err == nil || !strings.Contains(err.Error(), "保持暂停") {
		t.Fatalf("expected forwarding to remain paused, paused=%t error=%v", paused, err)
	}
	if len(ports) != 2 || ports[0] != 443 || ports[1] != previous.Port {
		t.Fatalf("expected candidate followed by rollback, got %v", ports)
	}
}
