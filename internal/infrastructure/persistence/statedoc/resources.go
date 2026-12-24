package statedoc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
)

// ResourceAddresses is the IPv4 destination list belonging to one authorization resource.
type ResourceAddresses []netip.Prefix

// PortRule restricts a resource's destinations to a specific L4 protocol and inclusive port range.
type PortRule struct {
	Protocol string // "tcp" or "udp"
	From     uint16 // 1..65535
	To       uint16 // From..65535
}

// Validate verifies protocol and inclusive port bounds.
func (r PortRule) Validate() error {
	if r.Protocol != "tcp" && r.Protocol != "udp" {
		return fmt.Errorf("invalid port protocol %q", r.Protocol)
	}
	if r.From == 0 || r.To == 0 || r.From > r.To {
		return fmt.Errorf("invalid port range %d-%d", r.From, r.To)
	}
	return nil
}

// String formats the rule as "tcp:5432" or "tcp:8000-8080".
func (r PortRule) String() string {
	if r.From == r.To {
		return fmt.Sprintf("%s:%d", r.Protocol, r.From)
	}
	return fmt.Sprintf("%s:%d-%d", r.Protocol, r.From, r.To)
}

// PortDestination authorizes a device to reach one IPv4 prefix on one L4 protocol/port range.
type PortDestination struct {
	Prefix   netip.Prefix
	Protocol string
	From     uint16
	To       uint16
}

// UnmarshalJSON accepts the single-prefix representation used by existing databases.
func (a *ResourceAddresses) UnmarshalJSON(data []byte) error {
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte{'"'}) {
		var prefix netip.Prefix
		if err := json.Unmarshal(data, &prefix); err != nil {
			return err
		}
		*a = ResourceAddresses{prefix}
		return nil
	}
	type addresses ResourceAddresses
	return json.Unmarshal(data, (*addresses)(a))
}
