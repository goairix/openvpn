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

func TestDetectDeployMode(t *testing.T) {
	base := func() deployProbe {
		return deployProbe{
			goos:       "linux",
			ppid:       100,
			getenv:     func(string) string { return "" },
			fileExists: func(string) bool { return false },
			readFile:   func(string) string { return "" },
		}
	}

	cases := []struct {
		name      string
		mutate    func(*deployProbe)
		wantMode  string
		wantLabel string
	}{
		{
			name: "kubernetes env",
			mutate: func(p *deployProbe) {
				p.getenv = func(k string) string {
					if k == "KUBERNETES_SERVICE_HOST" {
						return "10.96.0.1"
					}
					return ""
				}
			},
			wantMode:  "kubernetes",
			wantLabel: "Kubernetes",
		},
		{
			name: "kubernetes cgroup",
			mutate: func(p *deployProbe) {
				p.readFile = func(path string) string {
					if path == "/proc/1/cgroup" {
						return "0::/kubepods.slice/kubepods-burstable.slice/pod123"
					}
					return ""
				}
			},
			wantMode:  "kubernetes",
			wantLabel: "Kubernetes",
		},
		{
			name: "docker env marker",
			mutate: func(p *deployProbe) {
				p.fileExists = func(path string) bool { return path == "/.dockerenv" }
			},
			wantMode:  "docker",
			wantLabel: "Docker 容器",
		},
		{
			name: "podman marker",
			mutate: func(p *deployProbe) {
				p.fileExists = func(path string) bool { return path == "/run/.containerenv" }
			},
			wantMode:  "podman",
			wantLabel: "Podman 容器",
		},
		{
			name: "containerd cgroup",
			mutate: func(p *deployProbe) {
				p.readFile = func(path string) string {
					if path == "/proc/self/cgroup" {
						return "0::/system.slice/containerd.service"
					}
					return ""
				}
			},
			wantMode:  "container",
			wantLabel: "容器部署",
		},
		{
			name: "systemd invocation id",
			mutate: func(p *deployProbe) {
				p.getenv = func(k string) string {
					if k == "INVOCATION_ID" {
						return "abcdef123456"
					}
					return ""
				}
			},
			wantMode:  "systemd",
			wantLabel: "二进制 · systemd",
		},
		{
			name:      "plain binary",
			mutate:    func(*deployProbe) {},
			wantMode:  "binary",
			wantLabel: "二进制部署",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := base()
			tc.mutate(&p)
			gotMode, gotLabel := detectDeployModeWith(p)
			if gotMode != tc.wantMode || gotLabel != tc.wantLabel {
				t.Errorf("detectDeployModeWith = (%q, %q), want (%q, %q)", gotMode, gotLabel, tc.wantMode, tc.wantLabel)
			}
		})
	}
}
