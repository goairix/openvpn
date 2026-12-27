// Package model defines domain models for gateway policy publication and runtime state.
package model

import "net/netip"

// RuntimeStatus reports the WireGuard/OpenVPN protocol runtime receipt alongside nftables rules.
type RuntimeStatus struct {
	Version uint64 `json:",omitempty"`
	Digest  string `json:",omitempty"`
	Pending bool   `json:",omitempty"`
}

// PolicyStatus describes the active firewall and protocol runtime state confirmed by the gateway.
type PolicyStatus struct {
	Version           uint64         `json:",omitempty"`
	Digest            string         `json:",omitempty"`
	Blocked           bool           `json:",omitempty"`
	ConfigPaused      bool           `json:",omitempty"`
	Isolated          []netip.Addr   `json:",omitempty"`
	Runtime           *RuntimeStatus `json:",omitempty"`
	EdgeMuxListenAddr string         `json:",omitempty"`
}

// PublishResult describes the observed outcome of one policy publish attempt.
type PublishResult struct {
	State          string
	DesiredVersion uint64
	Active         PolicyStatus
	Err            error
}
