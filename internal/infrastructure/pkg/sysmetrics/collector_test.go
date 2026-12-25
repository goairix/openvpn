package sysmetrics

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestCollectorReadAndConcurrency(t *testing.T) {
	c := NewCollector(t.TempDir())
	snap, err := c.Read(context.Background())
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if snap.Host.Hostname == "" {
		t.Error("expected non-empty Hostname")
	}
	if snap.Host.Arch == "" {
		t.Error("expected non-empty Arch")
	}
	if snap.Process.PID <= 0 {
		t.Errorf("expected positive PID, got %d", snap.Process.PID)
	}
	if snap.Process.GoVersion == "" {
		t.Error("expected non-empty GoVersion")
	}
	if snap.Resources.CPU.Cores <= 0 {
		t.Errorf("expected positive CPU cores, got %d", snap.Resources.CPU.Cores)
	}
	if !snap.Resources.Disk.Available || snap.Resources.Disk.TotalBytes == 0 {
		t.Errorf("expected disk stats to be available, got %+v", snap.Resources.Disk)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, rErr := c.Read(context.Background()); rErr != nil {
				t.Errorf("concurrent Read failed: %v", rErr)
			}
		}()
	}
	wg.Wait()
}

func TestCollectorRunLoopCancelsCleanly(t *testing.T) {
	c := NewCollector(t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.RunLoop(ctx)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunLoop did not exit promptly after context cancel")
	}
}

func TestClassifyInterface(t *testing.T) {
	cases := map[string]string{
		"eth0":     "physical",
		"ens192":   "physical",
		"tun0":     "openvpn",
		"wg-vpn":   "wireguard",
		"xfrm-vpn": "ipsec",
		"docker0":  "virtual",
		"veth123":  "virtual",
	}
	for name, want := range cases {
		if got := classifyInterface(name); got != want {
			t.Errorf("classifyInterface(%q) = %q, want %q", name, got, want)
		}
	}
}
