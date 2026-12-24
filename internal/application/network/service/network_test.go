package service

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netsvc "github.com/goairix/openvpn/internal/domain/network/service"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	netrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/network"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

func TestSiteMappingPortReservedUntilConfirmedDeletion(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "network.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	if err := db.Commit(ctx, "system", "init", func(state *domain.State, v uint64) (domain.Snapshot, error) {
		state.Users = []domain.User{
			{ID: "local:admin", Username: "admin", Admin: true, SuperAdmin: true, Enabled: true},
		}
		return domain.Snapshot{Version: v}, nil
	}); err != nil {
		t.Fatalf("seed admin: %v", err)
	}

	committer := uow.NewPolicyCommitter(db, func(state *domain.State, v uint64) (domain.Snapshot, error) {
		if err := state.ValidateVPNs(); err != nil {
			return domain.Snapshot{}, err
		}
		return domain.Snapshot{Version: v}, nil
	})
	repo := netrepo.NewRepository(committer, db)
	wgSvc := NewWireGuardConfigService(repo, committer, nil)
	siteSvc := NewSiteService(repo, repo, netsvc.NewTopologyValidator(), committer, sharedadapter.NewCryptoIDGenerator())

	if err := wgSvc.Save(ctx, "local:admin", netmodel.WireGuardConfig{
		Enabled:       true,
		Port:          51820,
		PublicHost:    "vpn.example.com",
		TunnelNetwork: netip.MustParsePrefix("10.200.0.0/24"),
		MTU:           1420,
	}); err != nil {
		t.Fatalf("save wg: %v", err)
	}

	saved, err := siteSvc.Save(ctx, "local:admin", netmodel.Site{
		Name:        "Branch A",
		Protocol:    valueobject.ProtocolWireGuard,
		AccessMode:  netmodel.SiteAccessLAN,
		Prefixes:    []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		Mappings:    []valueobject.PrefixMapping{{Real: netip.MustParsePrefix("192.168.1.0/24"), Access: netip.MustParsePrefix("10.240.1.0/24")}},
		MappingPort: 52008,
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("save site A: %v", err)
	}

	// Mark deleted without releasing MappingPort.
	if err := siteSvc.Delete(ctx, "local:admin", saved.ID); err != nil {
		t.Fatalf("delete site A: %v", err)
	}

	// Another node trying to reuse port 52008 must be rejected with ErrMappingPortInUse.
	_, err = siteSvc.Save(ctx, "local:admin", netmodel.Site{
		Name:        "Branch B",
		Protocol:    valueobject.ProtocolWireGuard,
		AccessMode:  netmodel.SiteAccessLAN,
		Prefixes:    []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		Mappings:    []valueobject.PrefixMapping{{Real: netip.MustParsePrefix("192.168.1.0/24"), Access: netip.MustParsePrefix("10.240.2.0/24")}},
		MappingPort: 52008,
		Enabled:     true,
	})
	if !errors.Is(err, neterr.ErrMappingPortInUse) {
		t.Fatalf("expected ErrMappingPortInUse for unreleased port, got %v", err)
	}
}
