package model

import (
	"fmt"
	"strings"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
)

const (
	// MinQoSRateKbps is the lowest non-zero per-device rate limit (64 kbps).
	MinQoSRateKbps uint32 = 64
	// MaxQoSRateKbps is the upper sanity bound for per-device rate limits (10 Gbps).
	MaxQoSRateKbps uint32 = 10_000_000
)

// BandwidthLimit caps per-device downlink and uplink rates in kbps (0 means unlimited).
type BandwidthLimit struct {
	DownlinkKbps uint32 `json:",omitempty"`
	UplinkKbps   uint32 `json:",omitempty"`
}

// Validate checks that any non-zero rate falls within [MinQoSRateKbps, MaxQoSRateKbps].
func (b BandwidthLimit) Validate() error {
	if b.DownlinkKbps != 0 && (b.DownlinkKbps < MinQoSRateKbps || b.DownlinkKbps > MaxQoSRateKbps) {
		return neterr.ErrInvalidOpenVPNConfig.WithMessage(fmt.Sprintf("下行限速须为 0（不限）或 %d–%d kbps", MinQoSRateKbps, MaxQoSRateKbps))
	}
	if b.UplinkKbps != 0 && (b.UplinkKbps < MinQoSRateKbps || b.UplinkKbps > MaxQoSRateKbps) {
		return neterr.ErrInvalidOpenVPNConfig.WithMessage(fmt.Sprintf("上行限速须为 0（不限）或 %d–%d kbps", MinQoSRateKbps, MaxQoSRateKbps))
	}
	return nil
}

// QoSPolicy configures global default and per-user bandwidth caps; dedicated access nodes are always exempt.
type QoSPolicy struct {
	Enabled       bool                      `json:",omitempty"`
	DefaultLimit  *BandwidthLimit           `json:",omitempty"`
	UserOverrides map[string]BandwidthLimit `json:",omitempty"`
}

// NormalizeAndValidate cleans empty keys and validates all configured bandwidth caps.
func (p *QoSPolicy) NormalizeAndValidate() error {
	if p.DefaultLimit != nil {
		if err := p.DefaultLimit.Validate(); err != nil {
			return err
		}
		if p.DefaultLimit.DownlinkKbps == 0 && p.DefaultLimit.UplinkKbps == 0 {
			p.DefaultLimit = nil
		}
	}
	if len(p.UserOverrides) > 0 {
		clean := make(map[string]BandwidthLimit, len(p.UserOverrides))
		for rawID, lim := range p.UserOverrides {
			uid := strings.TrimSpace(rawID)
			if uid == "" {
				continue
			}
			if err := lim.Validate(); err != nil {
				return err
			}
			clean[uid] = lim
		}
		if len(clean) == 0 {
			p.UserOverrides = nil
		} else {
			p.UserOverrides = clean
		}
	} else {
		p.UserOverrides = nil
	}
	return nil
}
