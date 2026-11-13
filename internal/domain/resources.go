package domain

import (
	"bytes"
	"encoding/json"
	"net/netip"
)

// ResourceAddresses is the IPv4 destination list belonging to one authorization resource.
type ResourceAddresses []netip.Prefix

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
