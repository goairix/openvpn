package model

import "time"

// SystemOverview aggregates host metrics, service process metadata, network interfaces,
// and RBAC-clipped platform service health for the management console landing page.
type SystemOverview struct {
	ObservedAt     time.Time                 `json:"ObservedAt"`
	Host           HostOverview              `json:"Host"`
	Process        ProcessOverview           `json:"Process"`
	Resources      HostResourcesOverview     `json:"Resources"`
	Interfaces     NetworkInterfacesOverview `json:"Interfaces"`
	Services       []ServiceStatusItem       `json:"Services"`
	AttentionCount int                       `json:"AttentionCount"`
	CanDiagnose    bool                      `json:"CanDiagnose"`
	CanPublish     bool                      `json:"CanPublish"`
	Policy         *PolicySummary            `json:"Policy,omitempty"`
}

// PolicySummary summarizes desired vs active policy publication state for the overview banner.
type PolicySummary struct {
	State          string `json:"State"`
	ActiveVersion  uint64 `json:"ActiveVersion"`
	DesiredVersion uint64 `json:"DesiredVersion"`
	IsolatedCount  int    `json:"IsolatedCount"`
	Error          string `json:"Error,omitempty"`
}

// HostSnapshot is the host-local telemetry slice returned by HostMetricsReader.
type HostSnapshot struct {
	Host       HostOverview              `json:"Host"`
	Process    ProcessOverview           `json:"Process"`
	Resources  HostResourcesOverview     `json:"Resources"`
	Interfaces NetworkInterfacesOverview `json:"Interfaces"`
}

// PlatformOverviewSnapshot is the RBAC-clipped platform status slice returned by PlatformOverviewSource.
type PlatformOverviewSnapshot struct {
	PublicHost  string              `json:"PublicHost,omitempty"`
	Services    []ServiceStatusItem `json:"Services"`
	CanDiagnose bool                `json:"CanDiagnose"`
	CanPublish  bool                `json:"CanPublish"`
	Policy      *PolicySummary      `json:"Policy,omitempty"`
}

// HostOverview describes the host machine running openvpn-admin.
type HostOverview struct {
	Hostname      string `json:"Hostname"`
	OS            string `json:"OS"`
	Kernel        string `json:"Kernel"`
	Arch          string `json:"Arch"`
	UptimeSeconds int64  `json:"UptimeSeconds"`
	Timezone      string `json:"Timezone"`
	DeployMode    string `json:"DeployMode,omitempty"`  // "kubernetes", "docker", "podman", "container", "systemd", "binary"
	DeployLabel   string `json:"DeployLabel,omitempty"` // Human-readable deployment label
}

// ProcessOverview describes the running openvpn-admin control-plane binary and Go runtime.
type ProcessOverview struct {
	Version        string    `json:"Version"`
	Commit         string    `json:"Commit"`
	BuildTime      string    `json:"BuildTime"`
	StartedAt      time.Time `json:"StartedAt"`
	UptimeSeconds  int64     `json:"UptimeSeconds"`
	PID            int       `json:"PID"`
	GoVersion      string    `json:"GoVersion"`
	Platform       string    `json:"Platform"`
	CPUPercent     float64   `json:"CPUPercent"`
	RSSBytes       uint64    `json:"RSSBytes"`
	HeapAllocBytes uint64    `json:"HeapAllocBytes"`
	HeapSysBytes   uint64    `json:"HeapSysBytes"`
	Goroutines     int       `json:"Goroutines"`
}

// HostResourcesOverview holds CPU, memory, disk, and network utilization metrics.
type HostResourcesOverview struct {
	CPU     CPUOverview     `json:"CPU"`
	Memory  MemoryOverview  `json:"Memory"`
	Disk    DiskOverview    `json:"Disk"`
	Network NetworkOverview `json:"Network"`
}

// CPUOverview reports host CPU usage, core count, load average, and rolling peak/average.
type CPUOverview struct {
	Available    bool     `json:"Available"`
	UsagePercent float64  `json:"UsagePercent"`
	PeakPercent  float64  `json:"PeakPercent"`
	AvgPercent   float64  `json:"AvgPercent"`
	Cores        int      `json:"Cores"`
	Load1        *float64 `json:"Load1,omitempty"`
	Load5        *float64 `json:"Load5,omitempty"`
	Load15       *float64 `json:"Load15,omitempty"`
}

// MemoryOverview reports host RAM and swap utilization with rolling peak/average.
type MemoryOverview struct {
	Available      bool    `json:"Available"`
	UsedBytes      uint64  `json:"UsedBytes"`
	TotalBytes     uint64  `json:"TotalBytes"`
	AvailableBytes uint64  `json:"AvailableBytes"`
	UsagePercent   float64 `json:"UsagePercent"`
	PeakPercent    float64 `json:"PeakPercent"`
	AvgPercent     float64 `json:"AvgPercent"`
	SwapEnabled    bool    `json:"SwapEnabled"`
	SwapUsedBytes  uint64  `json:"SwapUsedBytes"`
	SwapTotalBytes uint64  `json:"SwapTotalBytes"`
}

// DiskOverview reports disk space for the partition hosting the control-plane data directory.
type DiskOverview struct {
	Available    bool    `json:"Available"`
	Path         string  `json:"Path"`
	UsedBytes    uint64  `json:"UsedBytes"`
	TotalBytes   uint64  `json:"TotalBytes"`
	FreeBytes    uint64  `json:"FreeBytes"`
	UsagePercent float64 `json:"UsagePercent"`
}

// NetworkOverview reports aggregated host network throughput and cumulative counters.
type NetworkOverview struct {
	Available       bool    `json:"Available"`
	RxBytesPerSec   float64 `json:"RxBytesPerSec"`
	TxBytesPerSec   float64 `json:"TxBytesPerSec"`
	RxTotalBytes    uint64  `json:"RxTotalBytes"`
	TxTotalBytes    uint64  `json:"TxTotalBytes"`
	PeakRxBytesRate float64 `json:"PeakRxBytesRate"`
	PeakTxBytesRate float64 `json:"PeakTxBytesRate"`
}

// GatewayNetworkOverlay holds live network throughput and interfaces sampled from the gateway namespace.
type GatewayNetworkOverlay struct {
	Network    NetworkOverview        `json:"Network"`
	Interfaces []NetworkInterfaceItem `json:"Interfaces"`
}

// NetworkInterfacesOverview lists host and VPN tunnel network interfaces along with configured external endpoint.
type NetworkInterfacesOverview struct {
	Source     string                 `json:"Source,omitempty"` // "gateway" when fetched from gateway netns, otherwise local
	PublicHost string                 `json:"PublicHost,omitempty"`
	Items      []NetworkInterfaceItem `json:"Items"`
}

// NetworkInterfaceItem describes one active or VPN-managed host network interface.
type NetworkInterfaceItem struct {
	Name          string   `json:"Name"`
	Kind          string   `json:"Kind"` // "physical", "openvpn", "wireguard", "ipsec", "virtual"
	MAC           string   `json:"MAC,omitempty"`
	Up            bool     `json:"Up"`
	MTU           int      `json:"MTU"`
	IPv4          []string `json:"IPv4,omitempty"`
	IPv6          []string `json:"IPv6,omitempty"`
	RxBytes       uint64   `json:"RxBytes"`
	TxBytes       uint64   `json:"TxBytes"`
	RxBytesPerSec float64  `json:"RxBytesPerSec"`
	TxBytesPerSec float64  `json:"TxBytesPerSec"`
	HasCounters   bool     `json:"HasCounters"`
}

// ServiceHighlight is a single labeled inline value rendered in the service status row.
type ServiceHighlight struct {
	Label string `json:"Label,omitempty"`
	Value string `json:"Value"`
	Tone  string `json:"Tone,omitempty"` // "success", "warning", "error", "muted", "default"
}

// ServiceStatusItem summarizes one platform subsystem in the overview service list.
type ServiceStatusItem struct {
	Key        string             `json:"Key"`
	Name       string             `json:"Name"`
	Status     string             `json:"Status"` // "healthy", "warning", "error", "disabled"
	Highlights []ServiceHighlight `json:"Highlights"`
	Route      string             `json:"Route,omitempty"`
}
