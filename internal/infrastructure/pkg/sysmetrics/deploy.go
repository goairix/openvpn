package sysmetrics

import (
	"os"
	"runtime"
	"strings"
)

type deployProbe struct {
	goos       string
	ppid       int
	getenv     func(string) string
	fileExists func(string) bool
	readFile   func(string) string
}

func defaultDeployProbe() deployProbe {
	return deployProbe{
		goos:   runtime.GOOS,
		ppid:   os.Getppid(),
		getenv: os.Getenv,
		fileExists: func(p string) bool {
			_, err := os.Stat(p)
			return err == nil
		},
		readFile: func(p string) string {
			b, err := os.ReadFile(p)
			if err != nil {
				return ""
			}
			return string(b)
		},
	}
}

func detectDeployMode() (mode, label string) {
	return detectDeployModeWith(defaultDeployProbe())
}

func detectDeployModeWith(p deployProbe) (mode, label string) {
	// 1. Kubernetes (Pod env, serviceaccount mount, cgroup, or kubelet mountinfo).
	if strings.TrimSpace(p.getenv("KUBERNETES_SERVICE_HOST")) != "" ||
		p.fileExists("/var/run/secrets/kubernetes.io/serviceaccount") {
		return "kubernetes", "Kubernetes"
	}

	var cgroupLower, mountLower string
	if p.goos == "linux" {
		cgroupLower = strings.ToLower(p.readFile("/proc/1/cgroup") + "\n" + p.readFile("/proc/self/cgroup"))
		mountLower = strings.ToLower(p.readFile("/proc/1/mountinfo"))
		if strings.Contains(cgroupLower, "kubepods") || strings.Contains(mountLower, "/kubelet/") {
			return "kubernetes", "Kubernetes"
		}
	}

	// 2. Docker container.
	containerEnv := strings.ToLower(strings.TrimSpace(p.getenv("container")))
	if p.fileExists("/.dockerenv") ||
		containerEnv == "docker" ||
		strings.Contains(cgroupLower, "docker") ||
		strings.Contains(mountLower, "/docker/containers/") {
		return "docker", "Docker 容器"
	}

	// 3. Podman container.
	if p.fileExists("/run/.containerenv") ||
		containerEnv == "podman" ||
		strings.Contains(cgroupLower, "libpod") {
		return "podman", "Podman 容器"
	}

	// 4. Other container runtimes (containerd / CRI-O / LXC).
	if containerEnv != "" ||
		strings.Contains(cgroupLower, "containerd") ||
		strings.Contains(cgroupLower, "crio") ||
		strings.Contains(cgroupLower, "lxc") {
		return "container", "容器部署"
	}

	// 5. Native binary managed by systemd.
	if strings.TrimSpace(p.getenv("INVOCATION_ID")) != "" ||
		strings.TrimSpace(p.getenv("NOTIFY_SOCKET")) != "" {
		return "systemd", "二进制 · systemd"
	}
	if p.goos == "linux" && p.ppid == 1 && strings.TrimSpace(p.readFile("/proc/1/comm")) == "systemd" {
		return "systemd", "二进制 · systemd"
	}

	// 6. Plain native binary.
	return "binary", "二进制部署"
}
