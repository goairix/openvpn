//go:build !linux && !darwin

package sysmetrics

import (
	"runtime"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

func readOSMeta() (osName, kernel string, uptimeSec int64) {
	return runtime.GOOS, runtime.GOOS, 0
}

func readHostCPUTicks() cpuTicks {
	return cpuTicks{}
}

func readLoadAvg() (l1, l5, l15 float64, ok bool) {
	return 0, 0, 0, false
}

func readMemoryOverview() obsmodel.MemoryOverview {
	return obsmodel.MemoryOverview{}
}

func readDiskOverview(path string) obsmodel.DiskOverview {
	return obsmodel.DiskOverview{Path: path}
}

func readProcessCPUTime() (time.Duration, bool) {
	return 0, false
}

func readProcessRSSBytes() uint64 {
	return 0
}

func readNetDevCounters() (map[string]netCounters, bool) {
	return nil, false
}
