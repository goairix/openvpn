package facade

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// initializeSite preserves legacy bindings before allocating any new address.
func initializeSite(st *domain.State, node *domain.Site) error {
	if node.DeploymentID == "" {
		for {
			var b [6]byte
			if _, err := rand.Read(b[:]); err != nil {
				return err
			}
			id := "wg-" + hex.EncodeToString(b[:])
			used := false
			for _, n := range st.Sites {
				if n.DeploymentID == id {
					used = true
					break
				}
			}
			if !used {
				node.DeploymentID = id
				break
			}
		}
	}
	if node.Protocol == domain.ProtocolWireGuard && !node.TunnelAddress.IsValid() {
		for _, d := range st.Devices {
			if d.SiteID == node.ID && !d.Revoked {
				node.TunnelAddress = d.TunnelIP
				break
			}
		}
		if !node.TunnelAddress.IsValid() {
			ip, err := domain.AllocateWireGuardIP(*st)
			if err != nil {
				return err
			}
			node.TunnelAddress = ip
		}
	}
	return nil
}

// MigrateSites runs before publication; the transaction rolls back on any conflicting legacy identity.
func (s *Service) MigrateSites(ctx context.Context) error {
	unchanged := errors.New("nodes already migrated")
	err := s.Update(ctx, "system", "node.migrate", func(st *domain.State) error {
		ids := make([]string, 0, len(st.Sites))
		for id, n := range st.Sites {
			if !n.Deleted && (n.DeploymentID == "" || n.Protocol == domain.ProtocolWireGuard && !n.TunnelAddress.IsValid()) {
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 && st.NodeVersion >= 1 {
			return unchanged
		}
		st.NodeVersion = 1
		slices.Sort(ids)
		// Reserve all old credentials before assigning previously unissued nodes.
		for _, id := range ids {
			n := st.Sites[id]
			if n.Protocol == domain.ProtocolWireGuard && !n.TunnelAddress.IsValid() {
				for _, d := range st.Devices {
					if d.SiteID == id && !d.Revoked {
						n.TunnelAddress = d.TunnelIP
						break
					}
				}
			}
			st.Sites[id] = n
		}
		for _, id := range ids {
			n := st.Sites[id]
			if err := initializeSite(st, &n); err != nil {
				return fmt.Errorf("迁移节点 %s: %w", n.Name, err)
			}
			st.Sites[id] = n
		}
		return nil
	})
	if errors.Is(err, unchanged) {
		return nil
	}
	return err
}
